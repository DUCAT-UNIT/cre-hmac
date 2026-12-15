// Package pricebucket mirrors the bounded integer producer rules in core-ts
// src/lib/price/bucket.ts and Guardian's pinned ducat-protocol/price_bucket.rs.
// Vault balance selection remains the client's responsibility.
package pricebucket

import (
	"fmt"
	"math"
	"math/big"
	"strconv"
)

const MaxTerm uint64 = 9007199254740991
const MaxPublicationContracts uint64 = 10000

type Input struct {
	Minimum   float64 `json:"minimum"`
	Maximum   float64 `json:"maximum"`
	Step      float64 `json:"step"`
	Threshold float64 `json:"threshold"`
}

type Terms struct{ Scale, Minimum, Maximum, Step, Threshold uint64 }
type Bucket struct {
	Rate      uint64
	Threshold uint32
}

// Parse accepts ordinary numeric terms with at most two decimal places. The
// scale is selected by the step, then every term must fit that same scale.
func Parse(in Input) (Terms, error) {
	var out Terms
	values := []float64{in.Minimum, in.Maximum, in.Step, in.Threshold}
	fields := []string{"minimum", "maximum", "step", "threshold"}
	for i, v := range values {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return out, fmt.Errorf("invalid_decimal: %s", fields[i])
		}
		r, ok := new(big.Rat).SetString(strconv.FormatFloat(v, 'g', -1, 64))
		if !ok || !r.Mul(r, big.NewRat(100, 1)).IsInt() {
			return out, fmt.Errorf("invalid_decimal: %s", fields[i])
		}
		if v == 0 {
			return out, fmt.Errorf("non_positive: %s", fields[i])
		}
	}
	if in.Maximum < in.Minimum {
		return out, fmt.Errorf("invalid_range")
	}
	if in.Threshold > in.Minimum {
		return out, fmt.Errorf("invalid_threshold")
	}
	for _, scale := range []uint64{1, 10, 100} {
		if math.Round(in.Step*float64(scale))/float64(scale) == in.Step {
			out.Scale = scale
			break
		}
	}
	if out.Scale == 0 {
		return out, fmt.Errorf("unsupported_step")
	}
	terms := []*uint64{&out.Minimum, &out.Maximum, &out.Step, &out.Threshold}
	for i, v := range values {
		n := math.Round(v * float64(out.Scale))
		if n > float64(MaxTerm) || n/float64(out.Scale) != v {
			return out, fmt.Errorf("unrepresentable: %s", fields[i])
		}
		*terms[i] = uint64(n)
	}
	return out, nil
}

func (t Terms) validate() error {
	if (t.Scale != 1 && t.Scale != 10 && t.Scale != 100) || t.Minimum == 0 || t.Maximum < t.Minimum || t.Step == 0 || t.Threshold == 0 || t.Threshold > t.Minimum {
		return fmt.Errorf("invalid_input")
	}
	for _, v := range []uint64{t.Minimum, t.Maximum, t.Step, t.Threshold} {
		if v > MaxTerm {
			return fmt.Errorf("invalid_input")
		}
	}
	return nil
}

// ExactThreshold uses integer ceiling division; floating point ceil changes
// the commitment at boundaries such as 77541 * 1.35 / 4.05 == 25847.
func ExactThreshold(base uint32, threshold, bucket uint64) (*big.Int, error) {
	if base == 0 || threshold == 0 || bucket == 0 {
		return nil, fmt.Errorf("invalid_input")
	}
	product := new(big.Int).Mul(new(big.Int).SetUint64(uint64(base)), new(big.Int).SetUint64(threshold))
	q, r := new(big.Int), new(big.Int)
	q.QuoRem(product, new(big.Int).SetUint64(bucket), r)
	if r.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	return q, nil
}

// Generate retains the lowest bucket for each distinct, usable threshold and
// rejects excessive candidate counts before allocating or signing anything.
func Generate(t Terms, base uint32, maximum uint64) ([]Bucket, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	if maximum == 0 {
		return nil, fmt.Errorf("invalid_input")
	}
	count := (t.Maximum-t.Minimum)/t.Step + 1
	if count > maximum {
		return nil, fmt.Errorf("resource_failure")
	}
	out := make([]Bucket, 0, min(count, 1024))
	seen := map[uint32]bool{}
	for i := uint64(0); i < count; i++ {
		rate := t.Minimum + i*t.Step
		threshold, err := ExactThreshold(base, t.Threshold, rate)
		if err != nil {
			return nil, err
		}
		if threshold.Sign() <= 0 || threshold.Cmp(new(big.Int).SetUint64(uint64(base))) >= 0 {
			continue
		}
		price := uint32(threshold.Uint64())
		if !seen[price] {
			seen[price] = true
			out = append(out, Bucket{Rate: rate, Threshold: price})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no_usable_contracts")
	}
	return out, nil
}
