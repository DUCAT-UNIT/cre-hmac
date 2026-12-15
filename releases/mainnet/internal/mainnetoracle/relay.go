package mainnetoracle

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"ducat/internal/fallback"
	"ducat/internal/pricebucket"
	"ducat/shared"
)

// Implementations must use confidential HTTP. Only signed public events and
// already-breached derived preimages cross this boundary, never the oracle key.
type Relay interface {
	Query(map[string]any) ([]shared.NostrEvent, error)
	Publish([]shared.NostrEvent) error
}

func current(c *Config, r Relay, now int64) (*fallback.Snapshot, error) {
	e, err := r.Query(map[string]any{"kinds": []int{10000}, "authors": []string{c.OraclePubkey}, "limit": 1})
	if err != nil {
		return nil, err
	}
	if len(e) == 0 {
		return nil, nil
	}
	if len(e) != 1 {
		return nil, fmt.Errorf("ambiguous current snapshot")
	}
	return fallback.CheckSnapshot(e[0], c.Shared(), c.OraclePubkey, time.Unix(now, 0))
}

func ladder(c *Config, r Relay, s *fallback.Snapshot) ([]shared.NostrEvent, error) {
	terms, err := c.Terms()
	if err != nil {
		return nil, err
	}
	buckets, err := pricebucket.Generate(terms, s.BasePrice, MaxContracts)
	if err != nil {
		return nil, err
	}
	var all []shared.NostrEvent
	for lo := 0; lo < len(buckets); lo += 300 {
		tags := []string{}
		for _, b := range buckets[lo:min(lo+300, len(buckets))] {
			tags = append(tags, fmt.Sprintf("%d-%s", s.BaseStamp, strconv.FormatFloat(float64(b.Rate)/float64(terms.Scale), 'g', -1, 64)))
		}
		e, err := r.Query(map[string]any{"kinds": []int{30000}, "authors": []string{c.OraclePubkey}, "#d": tags, "limit": 400})
		if err != nil {
			return nil, err
		}
		all = append(all, e...)
	}
	if err = fallback.CheckLadder(all, s); err != nil {
		return nil, err
	}
	return all, nil
}

func CompleteQuote(c *Config, r Relay, now int64) (*fallback.Snapshot, []shared.NostrEvent, error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	s, err := current(c, r, now)
	if err != nil {
		return nil, nil, err
	}
	if s == nil || s.BaseStamp <= 0 || now-s.BaseStamp > 120 {
		return nil, nil, fmt.Errorf("no fresh published observation")
	}
	e, err := ladder(c, r, s)
	return s, e, err
}

// Publish validates the complete sealed ladder on readback before promoting it.
// At most 15 HTTP calls for 900 contracts; no unbounded retries. A newer current
// quote is never deliberately replaced. Nostr replaceable-event ordering also
// prevents an older timestamp winning a concurrent publication.
func Publish(c *Config, k KeyMaterial, r Relay, p Price, now func() int64) error {
	b, err := Bundle(c, k, p, now())
	if err != nil {
		return err
	}
	var s fallback.Snapshot
	if err = json.Unmarshal([]byte(b.Current.Content), &s); err != nil {
		return err
	}
	previous, err := current(c, r, now())
	if err != nil {
		return err
	}
	if previous != nil && previous.BaseStamp >= p.Stamp {
		return fmt.Errorf("observation already published or superseded")
	}
	if err = r.Publish([]shared.NostrEvent{b.Pending}); err != nil {
		return err
	}
	for lo := 0; lo < len(b.Ladder); lo += 130 {
		if err = r.Publish(b.Ladder[lo:min(lo+130, len(b.Ladder))]); err != nil {
			return err
		}
	}
	if _, err = ladder(c, r, &s); err != nil {
		return err
	}
	previous, err = current(c, r, now())
	if err != nil {
		return err
	}
	if previous != nil && previous.BaseStamp >= p.Stamp {
		return fmt.Errorf("observation superseded before promotion")
	}
	if now()-p.Stamp > 120 {
		return fmt.Errorf("observation expired during publication")
	}
	if err = r.Publish([]shared.NostrEvent{b.Current}); err != nil {
		return err
	}
	actual, err := current(c, r, now())
	if err != nil {
		return err
	}
	if actual == nil || actual.BaseStamp != p.Stamp || actual.BasePrice != p.Dollars {
		return fmt.Errorf("current snapshot readback mismatch")
	}
	return nil
}

func Evaluate(c *Config, k KeyMaterial, r Relay, contracts []shared.CommittedQuote, now func() int64) (*shared.EvaluateQuotesResponse, error) {
	s, _, err := CompleteQuote(c, r, now())
	if err != nil {
		return nil, err
	}
	events, err := Breaches(c, k, s, contracts, now())
	if err != nil {
		return nil, err
	}
	response := &shared.EvaluateQuotesResponse{CurrentPrice: float64(s.BasePrice), EvaluatedAt: s.BaseStamp, Results: make([]shared.QuoteEvaluationResult, len(contracts))}
	revealed := map[string]*string{}
	for _, event := range events {
		var q shared.CommittedQuote
		if err = json.Unmarshal([]byte(event.Content), &q); err != nil {
			return nil, err
		}
		revealed[q.TholdHash] = q.TholdKey
	}
	for i, q := range contracts {
		secret := q.TholdKey
		if v, ok := revealed[q.TholdHash]; ok {
			secret = v
		}
		status := "active"
		if secret != nil {
			status = "breached"
		}
		response.Results[i] = shared.QuoteEvaluationResult{TholdHash: q.TholdHash, Status: status, TholdKey: secret, CurrentPrice: float64(s.BasePrice), TholdPrice: float64(q.TholdPrice)}
	}
	response.ComputeSummary()
	if len(events) == 0 {
		return response, nil
	}
	if now()-s.BaseStamp > 120 {
		return nil, fmt.Errorf("observation expired before breach publication")
	}
	if err = r.Publish(events); err != nil {
		return nil, err
	}
	ids := []string{}
	for _, e := range events {
		ids = append(ids, e.ID)
	}
	got, err := r.Query(map[string]any{"ids": ids, "authors": []string{c.OraclePubkey}, "kinds": []int{1000}, "limit": len(ids)})
	if err != nil {
		return nil, err
	}
	if len(got) != len(ids) {
		return nil, fmt.Errorf("breach publication incomplete")
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for _, e := range got {
		if !want[e.ID] || fallback.VerifyEvent(e, c.OraclePubkey) != nil {
			return nil, fmt.Errorf("invalid breach readback")
		}
		delete(want, e.ID)
	}
	return response, nil
}
