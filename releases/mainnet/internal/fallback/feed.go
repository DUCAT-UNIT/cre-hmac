package fallback

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ducat/datafeed"
	"ducat/shared"
)

type Observation struct {
	Price     float64 `json:"price"`
	Stamp     int64   `json:"stamp"`
	Block     uint64  `json:"block"`
	UpdatedAt int64   `json:"updated_at"`
}

type Feed struct {
	Latest bool // Use the latest common block for primary publishing and evaluation.
	URLs   [2]string
	Client *http.Client
}

func (f *Feed) Validate() error {
	hosts := map[string]bool{}
	for _, raw := range f.URLs {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("invalid RPC URL")
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
			return fmt.Errorf("RPC must use HTTPS")
		}
		if hosts[u.Host] {
			return fmt.Errorf("two distinct RPC endpoints are required")
		}
		hosts[u.Host] = true
	}
	return nil
}

func (f *Feed) rpc(ctx context.Context, endpoint, method string, params any, out any) error {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	var response struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := JSONRequest(ctx, f.Client, "POST", endpoint, body, nil, &response); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if len(response.Error) != 0 && string(response.Error) != "null" {
		return fmt.Errorf("%s: RPC error", method)
	}
	if len(response.Result) == 0 || string(response.Result) == "null" {
		return fmt.Errorf("%s: missing result", method)
	}
	if err := json.Unmarshal(response.Result, out); err != nil {
		return fmt.Errorf("%s: malformed result", method)
	}
	return nil
}

type header struct {
	Number    string `json:"number"`
	Timestamp string `json:"timestamp"`
	Hash      string `json:"hash"`
}

func quantity(s string) (uint64, error) {
	if !strings.HasPrefix(s, "0x") || len(s) < 3 {
		return 0, fmt.Errorf("invalid RPC quantity")
	}
	return strconv.ParseUint(s[2:], 16, 64)
}

// Read replaces DON consensus with agreement between two independently
// operated RPC endpoints at the same block. Disagreement always fails closed.
func (f *Feed) Read(ctx context.Context, c *shared.Config, now time.Time) (*Observation, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if c.PriceSource != "onchain" || c.OnchainFeed == nil ||
		c.OnchainFeed.ChainName != "ethereum-mainnet" || c.OnchainFeed.ChainSelector != 5009297550715157269 {
		return nil, fmt.Errorf("fallback requires Ethereum mainnet on-chain feed")
	}
	if err := c.OnchainFeed.Validate(); err != nil {
		return nil, err
	}
	var heads [2]uint64
	for i, endpoint := range f.URLs {
		var chainID string
		if err := f.rpc(ctx, endpoint, "eth_chainId", []any{}, &chainID); err != nil {
			return nil, err
		}
		if chainID != "0x1" {
			return nil, fmt.Errorf("RPC is not Ethereum mainnet")
		}
		var h header
		if err := f.rpc(ctx, endpoint, "eth_getBlockByNumber", []any{"latest", false}, &h); err != nil {
			return nil, err
		}
		n, err := quantity(h.Number)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("invalid head number")
		}
		heads[i] = n
	}
	n := min(heads[0], heads[1])
	// Fill the missing previous-minute observation using an actual block from
	// that minute. Merely stamping a current observation into the past would
	// misrepresent the price. Publishing the current minute instead would also
	// make the next check skip and only fill every other minute during outages.
	cutoff := now.UTC().Truncate(time.Minute).Unix() - 1
	found := f.Latest
	for lookback := 0; !f.Latest && lookback < 12 && n > 0; lookback++ {
		var h header
		if err := f.rpc(ctx, f.URLs[0], "eth_getBlockByNumber", []any{fmt.Sprintf("0x%x", n), false}, &h); err != nil {
			return nil, err
		}
		got, err := quantity(h.Number)
		if err != nil || got != n {
			return nil, fmt.Errorf("wrong block during previous-minute lookup")
		}
		stamp, err := quantity(h.Timestamp)
		if err != nil {
			return nil, err
		}
		if int64(stamp) <= cutoff {
			if int64(stamp) < PreviousMinuteStart(now) {
				return nil, fmt.Errorf("no Ethereum block in the previous minute")
			}
			found = true
			break
		}
		n--
	}
	if !found {
		return nil, fmt.Errorf("previous-minute block not found within bounded lookback")
	}
	blockTag := fmt.Sprintf("0x%x", n)
	var pinned [2]header
	var replies [2][3]string
	for i, endpoint := range f.URLs {
		if err := f.rpc(ctx, endpoint, "eth_getBlockByNumber", []any{blockTag, false}, &pinned[i]); err != nil {
			return nil, err
		}
		got, err := quantity(pinned[i].Number)
		if err != nil || got != n || len(pinned[i].Hash) != 66 {
			return nil, fmt.Errorf("RPC returned wrong pinned block")
		}
		stamp, err := quantity(pinned[i].Timestamp)
		if err != nil {
			return nil, err
		}
		if err := datafeed.ValidateBlockTimestamp(stamp, now.Unix(), shared.OnchainMaxBlockAgeSec, shared.OnchainMaxFutureSkewSec); err != nil {
			return nil, err
		}
		for j, data := range [][]byte{datafeed.DescriptionCalldata(), datafeed.DecimalsCalldata(), datafeed.LatestRoundDataCalldata()} {
			args := []any{map[string]string{"to": c.OnchainFeed.AggregatorAddress, "data": "0x" + hex.EncodeToString(data)}, blockTag}
			if err := f.rpc(ctx, endpoint, "eth_call", args, &replies[i][j]); err != nil {
				return nil, err
			}
		}
	}
	if pinned[0] != pinned[1] {
		return nil, fmt.Errorf("RPC providers disagree on pinned block")
	}
	var decoded [3][]byte
	for i := range decoded {
		if !strings.EqualFold(replies[0][i], replies[1][i]) {
			return nil, fmt.Errorf("RPC providers disagree on feed result %d", i)
		}
		if !strings.HasPrefix(replies[0][i], "0x") {
			return nil, fmt.Errorf("invalid RPC data encoding")
		}
		var err error
		decoded[i], err = hex.DecodeString(replies[0][i][2:])
		if err != nil {
			return nil, fmt.Errorf("invalid RPC hex result")
		}
	}
	desc, err := datafeed.DecodeString(decoded[0])
	if err != nil || desc != c.OnchainFeed.ExpectedDescription {
		return nil, fmt.Errorf("feed description mismatch")
	}
	scale, err := datafeed.DecodeUint8(decoded[1])
	if err != nil || int(scale) != c.OnchainFeed.ExpectedDecimals {
		return nil, fmt.Errorf("feed decimals mismatch")
	}
	round, err := datafeed.DecodeLatestRoundData(decoded[2])
	if err != nil {
		return nil, err
	}
	stamp, _ := quantity(pinned[0].Timestamp)
	if err := datafeed.ValidateRound(round, datafeed.RoundChecks{Now: int64(stamp), MaxStalenessSec: c.OnchainFeed.MaxStalenessSec, MaxFutureSkewSec: shared.OnchainMaxFutureSkewSec}); err != nil {
		return nil, err
	}
	price, err := datafeed.AnswerToDecimal(round.Answer, scale)
	if err != nil {
		return nil, err
	}
	value, _ := price.Float64()
	if value < shared.MinReasonablePrice || value > shared.MaxReasonablePrice {
		return nil, fmt.Errorf("feed price outside BTC bounds")
	}
	return &Observation{Price: value, Stamp: int64(stamp), Block: n, UpdatedAt: int64(round.UpdatedAt)}, nil
}
