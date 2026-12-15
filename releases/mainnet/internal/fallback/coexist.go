package fallback

import (
	"context"
	"fmt"

	"ducat/shared"
)

// pendingReady preserves a signed compatible pending snapshot, including a
// newer one from an in-flight CRE execution. Pending is a preload hint, not
// evidence of successful publication or recovery.
func (w *Worker) pendingReady(ctx context.Context, desired shared.NostrEvent) (bool, error) {
	events, err := w.Relay.Query(ctx, map[string]any{"kinds": []int{10001}, "authors": []string{w.Author}, "limit": 1})
	if err != nil {
		return false, err
	}
	if len(events) == 0 {
		return false, nil
	}
	if len(events) != 1 {
		return false, fmt.Errorf("unexpected number of pending snapshots")
	}
	existing, err := checkSnapshotKind(events[0], w.Config, w.Author, w.Now(), 10001)
	if err != nil {
		return false, fmt.Errorf("invalid existing pending snapshot: %w", err)
	}
	if existing.BaseStamp < desired.CreatedAt {
		return false, nil
	}
	target, err := checkSnapshotKind(desired, w.Config, w.Author, w.Now(), 10001)
	if err != nil {
		return false, err
	}
	if existing.BaseStamp == target.BaseStamp && existing.BasePrice != target.BasePrice {
		return false, fmt.Errorf("conflicting prices at the same pending timestamp")
	}
	if w.Log != nil {
		w.Log.Info("Reusing verified pending snapshot", "network", w.Config.Network,
			"pending_stamp", existing.BaseStamp, "quote_stamp", target.BaseStamp)
	}
	return true, nil
}

func (w *Worker) ensurePending(ctx context.Context, desired shared.NostrEvent) error {
	if ready, err := w.pendingReady(ctx, desired); err != nil || ready {
		return err
	}
	if err := w.Relay.Publish(ctx, []shared.NostrEvent{desired}); err != nil {
		// A concurrent pending publication may have won Nostr replacement
		// ordering. Reuse it only after independently validating the result.
		if ready, readErr := w.pendingReady(ctx, desired); readErr == nil && ready {
			return nil
		}
		return err
	}
	return nil
}

// missingLadder reuses valid entries for this exact committed observation.
// Never overwrite a different contract occupying the same timestamp/rate.
func (w *Worker) missingLadder(ctx context.Context, b *Bundle, snapshot *Snapshot) ([]shared.NostrEvent, error) {
	expected := make(map[string]int, len(b.Ladder))
	merged := append([]shared.NostrEvent(nil), b.Ladder...)
	seen := make(map[string]bool)
	for i, e := range b.Ladder {
		expected[tag(e, "d")] = i
	}
	for lo := 0; lo < len(b.Ladder); lo += 300 {
		tags := []string{}
		for _, e := range b.Ladder[lo:min(lo+300, len(b.Ladder))] {
			tags = append(tags, tag(e, "d"))
		}
		events, err := w.Relay.Query(ctx, map[string]any{"kinds": []int{30000}, "authors": []string{w.Author}, "#d": tags, "limit": 400})
		if err != nil {
			return nil, err
		}
		for _, e := range events {
			d := tag(e, "d")
			i, ok := expected[d]
			if !ok || seen[d] {
				return nil, fmt.Errorf("unexpected or duplicate existing ladder entry")
			}
			merged[i], seen[d] = e, true
		}
	}
	if len(seen) > 0 {
		if err := CheckLadder(merged, snapshot); err != nil {
			return nil, fmt.Errorf("existing ladder conflicts with observation: %w", err)
		}
		if w.Log != nil {
			w.Log.Info("Reusing verified ladder entries", "network", w.Config.Network,
				"stamp", snapshot.BaseStamp, "reused", len(seen))
		}
	}
	missing := make([]shared.NostrEvent, 0, len(b.Ladder)-len(seen))
	for _, e := range b.Ladder {
		if !seen[tag(e, "d")] {
			missing = append(missing, e)
		}
	}
	return missing, nil
}
