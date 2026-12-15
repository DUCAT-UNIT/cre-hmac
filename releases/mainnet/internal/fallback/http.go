package fallback

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ducat/shared"
)

type UpstreamError struct {
	Status          int
	SnapshotExpired bool
}

func (e *UpstreamError) Error() string { return fmt.Sprintf("upstream HTTP status %d", e.Status) }

func NewHTTPClient() *http.Client {
	return &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return fmt.Errorf("redirects are not allowed")
	}}
}

// JSONRequest bounds responses and never includes response bodies (which may
// contain credentials or arbitrary upstream text) in errors.
func JSONRequest(ctx context.Context, client *http.Client, method, url string, payload []byte, headers map[string]string, output any) error {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("invalid request URL")
	}
	req.Header.Set("User-Agent", "ducat-oracle-fallback/1")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		// Do not log a URL which could contain an RPC access token.
		return fmt.Errorf("outbound request failed (%T)", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return &UpstreamError{Status: resp.StatusCode, SnapshotExpired: resp.StatusCode == 400 && strings.TrimSpace(string(body)) == "Cursor references an expired snapshot"}
	}
	const max = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(body) > max {
		return fmt.Errorf("invalid or oversized response")
	}
	if output == nil {
		return nil
	}
	if err := json.Unmarshal(body, output); err != nil {
		return fmt.Errorf("invalid JSON response")
	}
	return nil
}

type Relay struct {
	URL    string
	Client *http.Client
}

func (r *Relay) Query(ctx context.Context, filter map[string]any) ([]shared.NostrEvent, error) {
	raw, err := json.Marshal(filter)
	if err != nil {
		return nil, err
	}
	var events []shared.NostrEvent
	err = JSONRequest(ctx, r.Client, "POST", strings.TrimRight(r.URL, "/")+"/api/query", raw, nil, &events)
	return events, err
}

func (r *Relay) CompleteQuote(ctx context.Context, c *shared.Config, author string, now time.Time) (*Snapshot, error) {
	events, err := r.Query(ctx, map[string]any{"kinds": []int{10000}, "authors": []string{author}, "limit": 1})
	if err != nil {
		return nil, fmt.Errorf("current snapshot query failed: %w", err)
	}
	if len(events) == 0 {
		return nil, nil
	}
	if len(events) != 1 {
		return nil, fmt.Errorf("unexpected number of current snapshots")
	}
	s, err := CheckSnapshot(events[0], c, author, now)
	if err != nil {
		return nil, fmt.Errorf("invalid current snapshot: %w", err)
	}
	if s.BaseStamp < PreviousMinuteStart(now) {
		return nil, nil
	}
	var ladder []shared.NostrEvent
	terms, buckets, err := snapshotBuckets(s)
	if err != nil {
		return nil, fmt.Errorf("invalid snapshot terms: %w", err)
	}
	// Stay below relays' 500-result query cap.
	for lo := 0; lo < len(buckets); lo += 300 {
		tags := []string{}
		for _, bucket := range buckets[lo:min(lo+300, len(buckets))] {
			tags = append(tags, dTag(s.BaseStamp, float64(bucket.Rate)/float64(terms.Scale)))
		}
		batch, err := r.Query(ctx, map[string]any{"kinds": []int{30000}, "authors": []string{author}, "#d": tags, "limit": 400})
		if err != nil {
			return nil, fmt.Errorf("ladder query failed: %w", err)
		}
		ladder = append(ladder, batch...)
	}
	if len(ladder) < len(buckets) {
		return nil, nil // A current snapshot alone is insufficient.
	}
	if err := CheckLadder(ladder, s); err != nil {
		return nil, fmt.Errorf("invalid current ladder: %w", err)
	}
	return s, nil
}

func (r *Relay) Publish(ctx context.Context, events []shared.NostrEvent) error {
	raw, err := json.Marshal(events)
	if err != nil {
		return err
	}
	var compressed bytes.Buffer
	w, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return err
	}
	if _, err = w.Write(raw); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	var reply struct {
		Success   bool `json:"success"`
		Published int  `json:"published"`
		Failed    int  `json:"failed"`
	}
	err = JSONRequest(ctx, r.Client, "POST", strings.TrimRight(r.URL, "/")+"/api/quotes/batch", compressed.Bytes(),
		map[string]string{"Content-Encoding": "gzip", "X-Uncompressed-Body-Bytes": fmt.Sprint(len(raw))}, &reply)
	if err != nil {
		return err
	}
	if !reply.Success || reply.Failed != 0 || reply.Published != len(events) {
		return fmt.Errorf("relay did not acknowledge full batch: published=%d failed=%d expected=%d", reply.Published, reply.Failed, len(events))
	}
	return nil
}
