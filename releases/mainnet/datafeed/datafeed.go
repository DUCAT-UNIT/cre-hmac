// Package datafeed encodes calls to, and decodes replies from, a Chainlink
// Data Feed aggregator (AggregatorV3Interface) and applies the round sanity
// checks a price consumer must perform before trusting an answer.
//
// It is the on-chain counterpart of package datastream. Where datastream
// verifies DON signatures on an off-chain Data Streams report, the on-chain
// path gets its integrity from the CRE EVM capability: every Workflow DON node
// performs the read and the DON reaches consensus on the returned bytes before
// the workflow sees them. This package therefore only has to decode
// deterministically and reject rounds that are malformed, incomplete, carried
// over from an earlier round, dated in the future, or stale.
//
// Pure Go (no //go:build wasip1 tag) so it is unit-testable under a normal
// `go test`, mirroring the crypto and datastream packages. wasip1-safe: pure
// compute, no goroutines, no net, no os.
package datafeed

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/shopspring/decimal"
	"golang.org/x/crypto/sha3"
)

const (
	// wordSize is the size of a Solidity ABI word.
	wordSize = 32

	// uint80Bytes is the width of the roundId / answeredInRound fields.
	uint80Bytes = 10

	// LatestRoundDataReplyLen is the exact ABI-encoded size of
	//   latestRoundData() returns (uint80 roundId, int256 answer,
	//                              uint256 startedAt, uint256 updatedAt,
	//                              uint80 answeredInRound)
	// — five static words. Any other length is rejected.
	LatestRoundDataReplyLen = 5 * wordSize

	// MaxDescriptionLen bounds description() replies so a hostile or broken
	// contract cannot make the decoder walk an absurd length.
	MaxDescriptionLen = 256

	// MaxDecimals bounds decimals(): Chainlink feeds use 8 (USD pairs) or 18
	// (ETH pairs); anything above 18 is not a feed we should be reading.
	MaxDecimals = 18
)

// Function selectors: the first four bytes of keccak256 of the canonical
// AggregatorV3Interface signature. TestSelectorsMatchKeccak pins these to the
// hash so a typo here cannot silently call the wrong function.
var (
	LatestRoundDataSelector = [4]byte{0xfe, 0xaf, 0x96, 0x8c} // latestRoundData()
	DecimalsSelector        = [4]byte{0x31, 0x3c, 0xe5, 0x67} // decimals()
	DescriptionSelector     = [4]byte{0x72, 0x84, 0xe4, 0x16} // description()
)

// Selector computes the 4-byte ABI function selector for a canonical
// signature such as "latestRoundData()".
func Selector(signature string) [4]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(signature))
	var out [4]byte
	copy(out[:], h.Sum(nil)[:4])
	return out
}

// LatestRoundDataCalldata returns the calldata for latestRoundData().
func LatestRoundDataCalldata() []byte { return append([]byte(nil), LatestRoundDataSelector[:]...) }

// DecimalsCalldata returns the calldata for decimals().
func DecimalsCalldata() []byte { return append([]byte(nil), DecimalsSelector[:]...) }

// DescriptionCalldata returns the calldata for description().
func DescriptionCalldata() []byte { return append([]byte(nil), DescriptionSelector[:]...) }

// RoundData is the decoded latestRoundData() tuple.
type RoundData struct {
	RoundID         *big.Int // uint80: (phaseId << 64) | aggregatorRoundId
	Answer          *big.Int // int256, scaled by 10^decimals
	StartedAt       uint64   // unix seconds the round was started
	UpdatedAt       uint64   // unix seconds the answer was last updated
	AnsweredInRound *big.Int // uint80: round in which the answer was computed
}

// DecodeLatestRoundData decodes the ABI-encoded reply of latestRoundData().
// It is strict: the reply must be exactly five words, roundId and
// answeredInRound must fit in uint80, and the timestamps must fit in uint64.
func DecodeLatestRoundData(data []byte) (*RoundData, error) {
	if len(data) != LatestRoundDataReplyLen {
		return nil, fmt.Errorf("latestRoundData reply must be exactly %d bytes, got %d", LatestRoundDataReplyLen, len(data))
	}
	word := func(i int) []byte { return data[i*wordSize : (i+1)*wordSize] }

	roundID, err := decodeUint80(word(0), "roundId")
	if err != nil {
		return nil, err
	}
	answer := decodeInt256(word(1))
	startedAt, err := decodeUint64(word(2), "startedAt")
	if err != nil {
		return nil, err
	}
	updatedAt, err := decodeUint64(word(3), "updatedAt")
	if err != nil {
		return nil, err
	}
	answeredInRound, err := decodeUint80(word(4), "answeredInRound")
	if err != nil {
		return nil, err
	}

	return &RoundData{
		RoundID:         roundID,
		Answer:          answer,
		StartedAt:       startedAt,
		UpdatedAt:       updatedAt,
		AnsweredInRound: answeredInRound,
	}, nil
}

// DecodeUint8 decodes a single-word uint8 reply such as decimals().
func DecodeUint8(data []byte) (uint8, error) {
	if len(data) != wordSize {
		return 0, fmt.Errorf("uint8 reply must be exactly %d bytes, got %d", wordSize, len(data))
	}
	for i, b := range data[:wordSize-1] {
		if b != 0 {
			return 0, fmt.Errorf("uint8 reply has non-zero byte at offset %d: value does not fit in uint8", i)
		}
	}
	return data[wordSize-1], nil
}

// DecodeString decodes a single dynamic `string` return value such as
// description(): an offset word (must be 32), a length word, then the bytes
// right-padded with zeros to a word boundary. Padding is verified so a reply
// with trailing garbage is rejected.
func DecodeString(data []byte) (string, error) {
	if len(data) < 2*wordSize {
		return "", fmt.Errorf("string reply too short: %d bytes", len(data))
	}
	offset, err := decodeUint64(data[:wordSize], "offset")
	if err != nil {
		return "", err
	}
	if offset != wordSize {
		return "", fmt.Errorf("string reply has unexpected head offset %d (want %d)", offset, wordSize)
	}
	length, err := decodeUint64(data[wordSize:2*wordSize], "length")
	if err != nil {
		return "", err
	}
	if length > MaxDescriptionLen {
		return "", fmt.Errorf("string reply length %d exceeds maximum %d", length, MaxDescriptionLen)
	}
	n := int(length)
	padded := 2*wordSize + ((n+wordSize-1)/wordSize)*wordSize
	if len(data) != padded {
		return "", fmt.Errorf("string reply must be exactly %d bytes for length %d, got %d", padded, n, len(data))
	}
	body := data[2*wordSize : 2*wordSize+n]
	for i, b := range data[2*wordSize+n:] {
		if b != 0 {
			return "", fmt.Errorf("string reply has non-zero padding byte at offset %d", 2*wordSize+n+i)
		}
	}
	return string(body), nil
}

// RoundChecks parameterizes ValidateRound.
type RoundChecks struct {
	// Now is the reference clock in unix seconds. Callers pass the timestamp
	// of the block the round was read at, so both sides of every comparison
	// come from the chain's own clock.
	Now int64
	// MaxStalenessSec is the maximum allowed age (Now - UpdatedAt). It must
	// cover the feed's heartbeat plus a grace period, otherwise a healthy
	// feed that simply had nothing to report is rejected.
	MaxStalenessSec int64
	// MaxFutureSkewSec is how far UpdatedAt may exceed Now. On a consistent
	// chain an answer cannot be newer than the block it was read at, so this
	// only absorbs small inconsistencies; keep it small.
	MaxFutureSkewSec int64
}

// ValidateBlockTimestamp rejects a stale/future chain head against the runtime
// clock. Round freshness relative to a pinned block alone cannot detect a
// stalled chain or RPC. Both clocks must be available and expressed in seconds.
func ValidateBlockTimestamp(blockTime uint64, now, maxAgeSec, maxFutureSkewSec int64) error {
	if now <= 0 {
		return fmt.Errorf("runtime clock must be positive, got %d", now)
	}
	if blockTime == 0 || blockTime > uint64(1<<63-1) {
		return fmt.Errorf("block timestamp is invalid: %d", blockTime)
	}
	if maxAgeSec <= 0 || maxFutureSkewSec < 0 {
		return fmt.Errorf("invalid block freshness bounds")
	}
	age := now - int64(blockTime)
	if age < -maxFutureSkewSec {
		return fmt.Errorf("block timestamp %d is %ds ahead of runtime time %d (max %ds)", blockTime, -age, now, maxFutureSkewSec)
	}
	if age > maxAgeSec {
		return fmt.Errorf("block timestamp %d is stale: %ds before runtime time %d (max %ds)", blockTime, age, now, maxAgeSec)
	}
	return nil
}

// ValidateRound applies the checks a Chainlink feed consumer must perform
// before using an answer. It fails CLOSED: any doubt is an error.
func ValidateRound(rd *RoundData, c RoundChecks) error {
	if rd == nil {
		return fmt.Errorf("round data is nil")
	}
	if rd.RoundID == nil || rd.Answer == nil || rd.AnsweredInRound == nil {
		return fmt.Errorf("round data has nil fields")
	}
	if c.Now <= 0 {
		return fmt.Errorf("reference clock must be positive, got %d", c.Now)
	}
	if c.MaxStalenessSec <= 0 {
		return fmt.Errorf("max staleness must be positive, got %d", c.MaxStalenessSec)
	}
	if c.MaxFutureSkewSec < 0 {
		return fmt.Errorf("max future skew must not be negative, got %d", c.MaxFutureSkewSec)
	}
	if rd.RoundID.Sign() <= 0 {
		return fmt.Errorf("round id is zero: no round has been reported")
	}
	if rd.UpdatedAt == 0 {
		return fmt.Errorf("round %s is not complete (updatedAt=0)", rd.RoundID)
	}
	if rd.StartedAt > rd.UpdatedAt {
		return fmt.Errorf("round %s is malformed: startedAt %d after updatedAt %d", rd.RoundID, rd.StartedAt, rd.UpdatedAt)
	}
	if rd.Answer.Sign() <= 0 {
		return fmt.Errorf("round %s answer is non-positive: %s", rd.RoundID, rd.Answer)
	}
	// Classic "stale answer" guard: an answer computed in an earlier round
	// than the one being reported was carried over, not freshly observed.
	if rd.AnsweredInRound.Cmp(rd.RoundID) < 0 {
		return fmt.Errorf("round %s carries a stale answer from round %s", rd.RoundID, rd.AnsweredInRound)
	}
	updatedAt := int64(rd.UpdatedAt)
	if updatedAt < 0 {
		return fmt.Errorf("round %s updatedAt %d overflows int64", rd.RoundID, rd.UpdatedAt)
	}
	if updatedAt > c.Now+c.MaxFutureSkewSec {
		return fmt.Errorf("round %s updatedAt %d is %ds ahead of reference time %d (max %ds)",
			rd.RoundID, updatedAt, updatedAt-c.Now, c.Now, c.MaxFutureSkewSec)
	}
	if age := c.Now - updatedAt; age > c.MaxStalenessSec {
		return fmt.Errorf("round %s is stale: updatedAt %d is %ds before reference time %d (max %ds)",
			rd.RoundID, updatedAt, age, c.Now, c.MaxStalenessSec)
	}
	return nil
}

// AnswerToDecimal scales a raw feed answer by 10^-decimals exactly.
func AnswerToDecimal(answer *big.Int, decimals uint8) (decimal.Decimal, error) {
	if answer == nil {
		return decimal.Zero, fmt.Errorf("answer is nil")
	}
	if decimals > MaxDecimals {
		return decimal.Zero, fmt.Errorf("decimals %d exceeds maximum %d", decimals, MaxDecimals)
	}
	return decimal.NewFromBigInt(answer, -int32(decimals)), nil
}

// ParseAddress parses a 0x-prefixed (or bare) 40-hex-char EVM address.
func ParseAddress(s string) ([20]byte, error) {
	var out [20]byte
	h := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if len(h) != 40 {
		return out, fmt.Errorf("address must be 40 hex characters, got %d", len(h))
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return out, fmt.Errorf("address is not valid hex: %w", err)
	}
	copy(out[:], b)
	return out, nil
}

// FormatAddress renders a 20-byte address as lowercase 0x hex.
func FormatAddress(a [20]byte) string { return "0x" + hex.EncodeToString(a[:]) }

func decodeUint80(w []byte, field string) (*big.Int, error) {
	for i, b := range w[:wordSize-uint80Bytes] {
		if b != 0 {
			return nil, fmt.Errorf("%s has non-zero byte at offset %d: value does not fit in uint80", field, i)
		}
	}
	return new(big.Int).SetBytes(w), nil
}

func decodeUint64(w []byte, field string) (uint64, error) {
	for i, b := range w[:wordSize-8] {
		if b != 0 {
			return 0, fmt.Errorf("%s has non-zero byte at offset %d: value does not fit in uint64", field, i)
		}
	}
	return binary.BigEndian.Uint64(w[wordSize-8:]), nil
}

// decodeInt256 interprets a word as a two's-complement signed 256-bit value.
func decodeInt256(w []byte) *big.Int {
	v := new(big.Int).SetBytes(w)
	if w[0]&0x80 != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), 256))
	}
	return v
}
