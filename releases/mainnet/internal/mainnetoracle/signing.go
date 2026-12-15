package mainnetoracle

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	dc "ducat/crypto"
	"ducat/internal/evaluation"
	"ducat/internal/fallback"
	"ducat/shared"
)

// KeyMaterial comes from owner-bound confidential Vault retrieval after the
// enclave-generated ciphertext and its provenance have been verified.
// Tests inject public fixture material; no raw-key API is exposed to callers.
type KeyMaterial interface {
	Load() (*dc.KeyDerivation, error)
}

func key(c *Config, k KeyMaterial) (*dc.KeyDerivation, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if k == nil {
		return nil, fmt.Errorf("protected key provider unavailable")
	}
	material, err := k.Load()
	if err != nil {
		if material != nil {
			material.Zero()
		}
		if errors.Is(err, ErrCustodyUnavailable) {
			return nil, ErrCustodyUnavailable
		}
		return nil, fmt.Errorf("protected key provider failed")
	}
	if material == nil || material.SchnorrPubkey != c.OraclePubkey {
		if material != nil {
			material.Zero()
		}
		return nil, fmt.Errorf("mainnet oracle identity mismatch")
	}
	return material, nil
}

func Bundle(c *Config, k KeyMaterial, p Price, now int64) (*fallback.Bundle, error) {
	if p.Stamp <= 0 || p.Stamp > math.MaxUint32 || p.Stamp > now || now-p.Stamp > 120 || p.Dollars < 1000 || p.Dollars > 1000000 {
		return nil, fmt.Errorf("invalid price or timestamp")
	}
	material, err := key(c, k)
	if err != nil {
		return nil, err
	}
	defer material.Zero()
	b, err := fallback.Build(c.Shared(), material, float64(p.Dollars), p.Stamp)
	if err != nil {
		return nil, err
	}
	// Keep the wire protocol but identify this native CRE publisher accurately.
	for _, e := range []*shared.NostrEvent{&b.Pending, &b.Current} {
		e.Tags = [][]string{{"source", "cre-mainnet"}}
		if err = fallback.SignEvent(e, material); err != nil {
			return nil, err
		}
	}
	for i := range b.Ladder {
		for j, tag := range b.Ladder[i].Tags {
			if len(tag) == 2 && tag[0] == "source" {
				b.Ladder[i].Tags[j][1] = "cre-mainnet"
			}
		}
		if err = fallback.SignEvent(&b.Ladder[i], material); err != nil {
			return nil, err
		}
	}
	var s fallback.Snapshot
	if err = json.Unmarshal([]byte(b.Current.Content), &s); err != nil {
		return nil, err
	}
	if err = fallback.CheckLadder(b.Ladder, &s); err != nil {
		return nil, err
	}
	return b, nil
}

// Breaches authenticates every original before releasing any result. The
// observation is the verified last published quote, never a caller-supplied price.
func Breaches(c *Config, k KeyMaterial, s *fallback.Snapshot, contracts []shared.CommittedQuote, now int64) ([]shared.NostrEvent, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if s == nil || s.ChainNetwork != Network || s.OraclePubkey != c.OraclePubkey || s.BaseStamp > now || now-s.BaseStamp > 120 || s.BaseStamp <= 0 || s.BasePrice < 1000 || s.BasePrice > 1000000 {
		return nil, fmt.Errorf("invalid published observation")
	}
	if s.RateMin != c.RateMin || s.RateMax != c.RateMax || s.StepSize != c.StepSize || s.RateThold != c.LiquidationThold {
		return nil, fmt.Errorf("published terms differ from mainnet config")
	}
	if len(contracts) == 0 || len(contracts) > 14 {
		return nil, fmt.Errorf("evaluate requires 1..14 original contracts")
	}
	material, err := key(c, k)
	if err != nil {
		return nil, err
	}
	defer material.Zero()
	originals := make([]shared.CommittedQuote, len(contracts))
	seen := map[string]bool{}
	for i, q := range contracts {
		if q.TholdPrice >= q.BasePrice || q.BaseStamp > s.BaseStamp {
			return nil, fmt.Errorf("invalid original contract")
		}
		q, err = evaluation.Reconstruct(q, Network, c.OraclePubkey, q.TholdHash, s.BaseStamp)
		if err != nil {
			return nil, fmt.Errorf("original contract authentication failed")
		}
		if seen[q.ContractID] {
			return nil, fmt.Errorf("duplicate original contract")
		}
		seen[q.ContractID] = true
		originals[i] = q
	}
	events := []shared.NostrEvent{}
	for _, q := range originals {
		result, err := evaluation.Evaluate(q, Network, c.OraclePubkey, q.ContractID, s.BaseStamp, float64(s.BasePrice), hex.EncodeToString(material.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("original threshold derivation failed")
		}
		if result.TholdKey == nil || q.TholdKey != nil {
			continue
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		e := shared.NostrEvent{PubKey: c.OraclePubkey, CreatedAt: s.BaseStamp, Kind: 1000, Tags: [][]string{{"d", q.CommitHash}, {"h", q.CommitHash}, {"h", q.ContractID}, {"h", q.TholdHash}}, Content: string(raw)}
		if err = fallback.SignEvent(&e, material); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, nil
}
