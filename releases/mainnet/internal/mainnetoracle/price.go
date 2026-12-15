package mainnetoracle

import (
	"fmt"
	"math"
	"math/big"

	"ducat/datafeed"
)

// The production implementation routes only public reads through the CRE DON.
// All decoding, identity, round and price checks run in the TEE callback.
type ChainReader interface {
	Header() (block uint64, stamp int64, err error)
	Call(block uint64, address [20]byte, calldata []byte) ([]byte, error)
}
type Price struct {
	Dollars uint32
	Stamp   int64
}

func ReadPrice(c *Config, r ChainReader, now int64) (Price, error) {
	var out Price
	if err := c.Validate(); err != nil {
		return out, err
	}
	block, stamp, err := r.Header()
	if err != nil {
		return out, fmt.Errorf("public chain header unavailable")
	}
	if block == 0 || stamp <= 0 || stamp > math.MaxUint32 || datafeed.ValidateBlockTimestamp(uint64(stamp), now, 120, 0) != nil {
		return out, fmt.Errorf("invalid or stale chain header")
	}
	address, _ := datafeed.ParseAddress(Aggregator)
	descRaw, err := r.Call(block, address, datafeed.DescriptionCalldata())
	if err != nil {
		return out, fmt.Errorf("feed identity unavailable")
	}
	desc, err := datafeed.DecodeString(descRaw)
	if err != nil || desc != "BTC / USD" {
		return out, fmt.Errorf("wrong feed description")
	}
	decRaw, err := r.Call(block, address, datafeed.DecimalsCalldata())
	if err != nil {
		return out, fmt.Errorf("feed scale unavailable")
	}
	decimals, err := datafeed.DecodeUint8(decRaw)
	if err != nil || decimals != 8 {
		return out, fmt.Errorf("wrong feed decimals")
	}
	roundRaw, err := r.Call(block, address, datafeed.LatestRoundDataCalldata())
	if err != nil {
		return out, fmt.Errorf("feed round unavailable")
	}
	round, err := datafeed.DecodeLatestRoundData(roundRaw)
	if err != nil {
		return out, fmt.Errorf("invalid feed round")
	}
	if err = datafeed.ValidateRound(round, datafeed.RoundChecks{Now: stamp, MaxStalenessSec: c.MaxFeedAgeSeconds, MaxFutureSkewSec: 0}); err != nil {
		return out, fmt.Errorf("feed round rejected")
	}
	// Floor the 8-decimal on-chain price to the protocol's whole-dollar uint32.
	// No binary floating-point conversion occurs before the committed integer.
	dollars := new(big.Int).Quo(round.Answer, big.NewInt(100000000))
	if !dollars.IsUint64() || dollars.Uint64() < 1000 || dollars.Uint64() > 1000000 {
		return out, fmt.Errorf("price outside mainnet policy bounds")
	}
	return Price{Dollars: uint32(dollars.Uint64()), Stamp: stamp}, nil
}
