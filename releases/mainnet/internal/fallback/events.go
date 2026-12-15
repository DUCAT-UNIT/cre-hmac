// Package fallback runs the existing signed quote protocol outside CRE.
package fallback

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	dc "ducat/crypto"
	"ducat/internal/pricebucket"
	"ducat/shared"
)

type Snapshot struct {
	BasePrice    uint32  `json:"base_price"`
	BaseStamp    int64   `json:"base_stamp"`
	ChainNetwork string  `json:"chain_network"`
	OraclePubkey string  `json:"oracle_pubkey"`
	RateMin      float64 `json:"rate_min"`
	RateMax      float64 `json:"rate_max"`
	RateThold    float64 `json:"rate_thold"`
	StepSize     float64 `json:"step_size"`
	Source       string  `json:"-"`
}

type Bundle struct {
	Pending shared.NostrEvent
	Current shared.NostrEvent
	Ladder  []shared.NostrEvent
}

func eventHash(e shared.NostrEvent) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]any{0, e.PubKey, e.CreatedAt, e.Kind, e.Tags, e.Content}); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return hex.EncodeToString(sum[:]), nil
}

func VerifyEvent(e shared.NostrEvent, author string) error {
	if e.PubKey != author || e.Tags == nil {
		return fmt.Errorf("event author or tags mismatch")
	}
	hash, err := eventHash(e)
	if err != nil || hash != e.ID {
		return fmt.Errorf("event ID mismatch")
	}
	return dc.VerifySchnorrEventSignature(author, e.ID, e.Sig)
}

// SignEvent signs a native oracle event using the same NIP-01 encoding as CRE.
func SignEvent(e *shared.NostrEvent, keys *dc.KeyDerivation) error {
	var err error
	e.ID, err = eventHash(*e)
	if err != nil {
		return err
	}
	e.Sig, err = dc.SignSchnorr(keys.PrivateKey, e.ID)
	return err
}

func snapshotBuckets(s *Snapshot) (pricebucket.Terms, []pricebucket.Bucket, error) {
	terms, err := pricebucket.Parse(pricebucket.Input{Minimum: s.RateMin, Maximum: s.RateMax, Step: s.StepSize, Threshold: s.RateThold})
	if err != nil {
		return terms, nil, err
	}
	buckets, err := pricebucket.Generate(terms, s.BasePrice, pricebucket.MaxPublicationContracts)
	return terms, buckets, err
}

func dTag(stamp int64, rate float64) string {
	return fmt.Sprintf("%d-%s", stamp, strconv.FormatFloat(rate, 'g', -1, 64))
}

func tag(e shared.NostrEvent, name string) string {
	for _, t := range e.Tags {
		if len(t) == 2 && t[0] == name {
			return t[1]
		}
	}
	return ""
}

// Build uses exact integer thresholds from the current Core/Rust protocol,
// preserving contract serialization, event tags and five-minute expiry.
// It never publishes a threshold secret.
func Build(c *shared.Config, keys *dc.KeyDerivation, price float64, stamp int64) (*Bundle, error) {
	if c.WorkflowMode != "" {
		return nil, fmt.Errorf("native publisher requires unified mode")
	}
	if math.IsNaN(price) || math.IsInf(price, 0) || price < shared.MinReasonablePrice || price > shared.MaxReasonablePrice ||
		stamp <= 0 || stamp > math.MaxUint32 {
		return nil, fmt.Errorf("price or timestamp outside protocol bounds")
	}
	thold := c.LiquidationThold
	if thold == 0 {
		thold = 1.35
	}
	snapshot := Snapshot{BasePrice: uint32(price), BaseStamp: stamp, ChainNetwork: c.Network,
		OraclePubkey: keys.SchnorrPubkey, RateMin: c.RateMin, RateMax: c.RateMax, RateThold: thold, StepSize: c.StepSize}
	terms, buckets, err := snapshotBuckets(&snapshot)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	b := &Bundle{}
	for _, pair := range []struct {
		e *shared.NostrEvent
		k int
	}{{&b.Pending, 10001}, {&b.Current, 10000}} {
		*pair.e = shared.NostrEvent{PubKey: keys.SchnorrPubkey, CreatedAt: stamp, Kind: pair.k,
			Tags: [][]string{{"source", FallbackSource}}, Content: string(raw)}
		if err := SignEvent(pair.e, keys); err != nil {
			return nil, err
		}
	}
	secret := hex.EncodeToString(keys.PrivateKey)
	obs := dc.PriceObservation{OraclePubkey: keys.SchnorrPubkey, ChainNetwork: c.Network, BasePrice: uint32(price), BaseStamp: uint32(stamp)}
	for _, bucket := range buckets {
		rate := float64(bucket.Rate) / float64(terms.Scale)
		contract, err := dc.CreatePriceContract(secret, obs, bucket.Threshold)
		if err != nil {
			return nil, err
		}
		contract.TholdKey = nil
		raw, err := json.Marshal(contract)
		if err != nil {
			return nil, err
		}
		expires := strconv.FormatInt(stamp+300, 10)
		e := shared.NostrEvent{PubKey: keys.SchnorrPubkey, CreatedAt: stamp, Kind: 30000,
			Tags:    [][]string{{"d", dTag(stamp, rate)}, {"h", contract.CommitHash}, {"expires", expires}, {"expiration", expires}, {"source", FallbackSource}},
			Content: string(raw)}
		if err := SignEvent(&e, keys); err != nil {
			return nil, err
		}
		b.Ladder = append(b.Ladder, e)
	}
	return b, nil
}

// PreviousMinuteStart accepts either a completed quote from the previous
// wall-clock minute or a newer one. It does not backdate a replacement quote.
func PreviousMinuteStart(now time.Time) int64 {
	return now.UTC().Truncate(time.Minute).Add(-time.Minute).Unix()
}

func CheckSnapshot(e shared.NostrEvent, c *shared.Config, author string, now time.Time) (*Snapshot, error) {
	return checkSnapshotKind(e, c, author, now, 10000)
}

func checkSnapshotKind(e shared.NostrEvent, c *shared.Config, author string, now time.Time, kind int) (*Snapshot, error) {
	if err := VerifyEvent(e, author); err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal([]byte(e.Content), &s); err != nil {
		return nil, err
	}
	thold := c.LiquidationThold
	if thold == 0 {
		thold = 1.35
	}
	if e.Kind != kind || e.CreatedAt != s.BaseStamp || s.BaseStamp > now.Unix() ||
		s.OraclePubkey != author || s.ChainNetwork != c.Network ||
		s.RateMin != c.RateMin || s.RateMax != c.RateMax || s.StepSize != c.StepSize || s.RateThold != thold ||
		float64(s.BasePrice) < shared.MinReasonablePrice || float64(s.BasePrice) > shared.MaxReasonablePrice {
		return nil, fmt.Errorf("snapshot does not match configured protocol")
	}
	s.Source = tag(e, "source")
	return &s, nil
}

func CheckLadder(events []shared.NostrEvent, s *Snapshot) error {
	terms, buckets, err := snapshotBuckets(s)
	if err != nil {
		return err
	}
	if len(events) != len(buckets) {
		return fmt.Errorf("incomplete ladder: %d of %d events", len(events), len(buckets))
	}
	expected := make(map[string]uint32, len(buckets))
	for _, bucket := range buckets {
		expected[dTag(s.BaseStamp, float64(bucket.Rate)/float64(terms.Scale))] = bucket.Threshold
	}
	for _, e := range events {
		threshold, ok := expected[tag(e, "d")]
		if !ok || e.Kind != 30000 || e.CreatedAt != s.BaseStamp {
			return fmt.Errorf("unexpected or duplicate ladder event")
		}
		delete(expected, tag(e, "d"))
		if err := VerifyEvent(e, s.OraclePubkey); err != nil {
			return err
		}
		var c dc.PriceContract
		if err := json.Unmarshal([]byte(e.Content), &c); err != nil {
			return err
		}
		if c.TholdKey != nil || c.BasePrice != s.BasePrice || int64(c.BaseStamp) != s.BaseStamp ||
			c.ChainNetwork != s.ChainNetwork || c.OraclePubkey != s.OraclePubkey ||
			c.TholdPrice != threshold ||
			tag(e, "h") != c.CommitHash || tag(e, "expiration") != strconv.FormatInt(s.BaseStamp+300, 10) ||
			tag(e, "expires") != strconv.FormatInt(s.BaseStamp+300, 10) {
			return fmt.Errorf("ladder contract or expiry mismatch")
		}
		if err := dc.VerifyPriceContract(&c); err != nil {
			return err
		}
	}
	return nil
}

func signEvent(e *shared.NostrEvent, keys *dc.KeyDerivation) error { return SignEvent(e, keys) }
