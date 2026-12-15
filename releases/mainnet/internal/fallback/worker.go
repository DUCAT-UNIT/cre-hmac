package fallback

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	dc "ducat/crypto"
	"ducat/shared"
)

type QuoteRelay interface {
	CompleteQuote(context.Context, *shared.Config, string, time.Time) (*Snapshot, error)
	Query(context.Context, map[string]any) ([]shared.NostrEvent, error)
	Publish(context.Context, []shared.NostrEvent) error
}

type PriceFeed interface {
	Read(context.Context, *shared.Config, time.Time) (*Observation, error)
}

type Worker struct {
	Config    *shared.Config
	Author    string
	Relay     QuoteRelay
	Feed      PriceFeed
	LoadKey   func(context.Context) (*dc.KeyDerivation, error)
	Now       func() time.Time
	Log       *slog.Logger
	Primary   bool // Publish each current minute without waiting for a CRE outage.
	State     *Handover
	SaveState func(*Handover) error
}

type Result struct {
	Action    string `json:"action"`
	Network   string `json:"network"`
	Stamp     int64  `json:"stamp,omitempty"`
	Price     uint32 `json:"price,omitempty"`
	Events    int    `json:"events,omitempty"`
	Mode      string `json:"mode"`
	CREStreak int    `json:"cre_streak"`
	LastCRE   int64  `json:"last_cre,omitempty"`
}

func (w *Worker) ApplyAdjustment(ctx context.Context, obs *Observation) error {
	if !w.Config.EnablePriceAdjustment {
		return nil
	}
	events, err := w.Relay.Query(ctx, map[string]any{"kinds": []int{30078}, "authors": []string{w.Author}, "#d": []string{"price_adjustment_control"}, "limit": 1})
	if err != nil {
		return fmt.Errorf("adjustment query: %w", err)
	}
	if len(events) == 0 {
		return nil
	}
	e := events[0]
	if len(events) != 1 || e.Kind != 30078 || tag(e, "d") != "price_adjustment_control" || e.CreatedAt > w.Now().Unix() {
		return fmt.Errorf("invalid adjustment event")
	}
	if err := VerifyEvent(e, w.Author); err != nil {
		return err
	}
	var control struct {
		Pct       float64 `json:"pct"`
		ExpiresAt int64   `json:"expires_at"`
		SetAt     int64   `json:"set_at"`
	}
	if err := json.Unmarshal([]byte(e.Content), &control); err != nil {
		return fmt.Errorf("malformed adjustment")
	}
	if control.Pct == 0 || control.ExpiresAt <= obs.Stamp {
		return nil
	}
	if control.Pct < shared.MinAdjustmentPct || control.Pct > shared.MaxAdjustmentPct ||
		control.SetAt != e.CreatedAt || control.SetAt > obs.Stamp ||
		control.ExpiresAt <= control.SetAt || control.ExpiresAt-control.SetAt > 300 {
		return fmt.Errorf("adjustment outside allowed bounds")
	}
	obs.Price *= 1 + control.Pct/100
	return nil
}

// Run is fail-closed on read errors: an unreachable relay is not evidence of
// a missing quote. Only fully acknowledged ladders may be promoted.
func (w *Worker) Run(ctx context.Context, dryRun bool) (*Result, error) {
	result := &Result{Network: w.Config.Network}
	if w.State == nil || w.SaveState == nil {
		return nil, fmt.Errorf("persistent handover state is required")
	}
	check := func() (*Snapshot, error) {
		q, err := w.Relay.CompleteQuote(ctx, w.Config, w.Author, w.Now())
		if err != nil {
			return nil, err
		}
		if err := w.State.Observe(q, w.Now()); err != nil {
			return nil, err
		}
		if !dryRun {
			if err := w.SaveState(w.State); err != nil {
				return nil, fmt.Errorf("persist handover state: %w", err)
			}
		}
		result.Mode, result.CREStreak, result.LastCRE = w.State.Mode, w.State.Streak, w.State.LastCRE
		if w.Primary {
			result.Mode = "primary"
		}
		return q, nil
	}
	current, err := check()
	if err != nil {
		return nil, err
	}
	fresh := func(q *Snapshot) bool {
		return q != nil && (!w.Primary || q.BaseStamp >= w.Now().UTC().Truncate(time.Minute).Unix())
	}
	if w.Primary {
		result.Mode = "primary"
	}
	if !w.Primary && w.State.Mode == "standby" {
		result.Action = "standby"
		if current != nil {
			result.Stamp, result.Price = current.BaseStamp, current.BasePrice
		}
		return result, nil
	}
	if fresh(current) {
		result.Action, result.Stamp, result.Price = "skip_fresh", current.BaseStamp, current.BasePrice
		return result, nil
	}
	obs, err := w.Feed.Read(ctx, w.Config, w.Now())
	if err != nil {
		return nil, fmt.Errorf("price read: %w", err)
	}
	w.Log.Info("RPC providers agreed", "network", w.Config.Network, "block", obs.Block, "stamp", obs.Stamp, "price", obs.Price, "feed_updated_at", obs.UpdatedAt)
	if (!w.Primary && (obs.Stamp < PreviousMinuteStart(w.Now()) || obs.Stamp >= w.Now().UTC().Truncate(time.Minute).Unix())) ||
		(w.Primary && (obs.Stamp < w.Now().UTC().Truncate(time.Minute).Unix() || obs.Stamp > w.Now().Unix())) {
		return nil, fmt.Errorf("price block does not meet quote freshness window")
	}
	if err := w.ApplyAdjustment(ctx, obs); err != nil {
		return nil, err
	}
	keys, err := w.LoadKey(ctx)
	if err != nil {
		return nil, err
	}
	defer keys.Zero()
	if keys.SchnorrPubkey != w.Author {
		return nil, fmt.Errorf("signer does not match pinned oracle author")
	}
	b, err := Build(w.Config, keys, obs.Price, obs.Stamp)
	if err != nil {
		return nil, err
	}
	var snapshot Snapshot
	if err := json.Unmarshal([]byte(b.Current.Content), &snapshot); err != nil {
		return nil, err
	}
	if err := CheckLadder(b.Ladder, &snapshot); err != nil {
		return nil, fmt.Errorf("generated ladder verification: %w", err)
	}
	result.Stamp, result.Price, result.Events = obs.Stamp, snapshot.BasePrice, len(b.Ladder)
	if dryRun {
		result.Action = "dry_run_ready"
		return result, nil
	}
	// CRE may have finished while the fallback read and signed its data.
	if current, err = check(); err != nil {
		return nil, err
	} else if current != nil && ((!w.Primary) || current.BaseStamp >= obs.Stamp) {
		result.Action = "skip_race"
		return result, nil
	}
	if err := w.ensurePending(ctx, b.Pending); err != nil {
		return nil, fmt.Errorf("pending publish: %w", err)
	}
	missing, err := w.missingLadder(ctx, b, &snapshot)
	if err != nil {
		return nil, fmt.Errorf("existing ladder check: %w", err)
	}
	for i := 0; i < len(missing); i += 130 {
		if err := w.Relay.Publish(ctx, missing[i:min(i+130, len(missing))]); err != nil {
			return nil, fmt.Errorf("ladder chunk %d: %w", i/130, err)
		}
	}
	// Never advance a stale snapshot, and don't replace a late complete CRE
	// quote. Nostr timestamps additionally prevent overwriting a newer event.
	if w.Now().Unix()-obs.Stamp > 120 {
		return nil, fmt.Errorf("publication took too long; current snapshot withheld")
	}
	if current, err = check(); err != nil {
		return nil, err
	} else if current != nil && ((!w.Primary) || current.BaseStamp >= obs.Stamp) {
		result.Action = "skip_promotion_race"
		return result, nil
	}
	if err := w.Relay.Publish(ctx, []shared.NostrEvent{b.Current}); err != nil {
		return nil, fmt.Errorf("current publish: %w", err)
	}
	verified, err := check()
	if err != nil || verified == nil {
		return nil, fmt.Errorf("post-publication complete-quote verification failed")
	}
	result.Action = "published"
	return result, nil
}
