// Package mainnetoracle owns the fresh mainnet oracle's confidential computation.
// CRE adapters supply public chain reads and a protected key; no host signer is used.
package mainnetoracle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	dc "ducat/crypto"
	"ducat/internal/pricebucket"
	"ducat/shared"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const Name = "mainnet"
const Network = "main"
const ChainSelector uint64 = 5009297550715157269
const Aggregator = "0xF4030086522a5bEEa4988F8cA5B36dbC97BeE88c"
const MaxContracts = 900 // CRE's 15-call publication budget, not a protocol limit.
const LegacyOracle = "a12736a47c9e8f20c863bff8c35fa7db2d79875e5812f419799da2e8ec7cd41e"
const LegacyOwner = "0x8b9eDA4BC340cD9daF11641C8162ec28f155D837"

type Config struct {
	ContractName      string  `json:"contract_name"`
	Network           string  `json:"network"`
	AdminAddress      string  `json:"admin_address"`
	AuthorizedKey     string  `json:"authorized_key"`
	HTTPEnabled       *bool   `json:"http_enabled,omitempty"`
	OraclePubkey      string  `json:"oracle_pubkey"`
	RelayURL          string  `json:"relay_url"`
	RateMin           float64 `json:"rate_min"`
	RateMax           float64 `json:"rate_max"`
	StepSize          float64 `json:"step_size"`
	LiquidationThold  float64 `json:"liquidation_thold"`
	MaxFeedAgeSeconds int64   `json:"max_feed_age_seconds"`
}

func Parse(raw []byte) (*Config, error) {
	if len(raw) > 16384 {
		return nil, fmt.Errorf("config too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var c Config
	if err := d.Decode(&c); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("unexpected trailing config")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) Terms() (pricebucket.Terms, error) {
	return pricebucket.Parse(pricebucket.Input{Minimum: c.RateMin, Maximum: c.RateMax, Step: c.StepSize, Threshold: c.LiquidationThold})
}

// Existing profiles retain authenticated HTTP. A publisher-only launch must
// explicitly disable it and omit the unused caller address.
func (c *Config) HTTPActive() bool { return c.HTTPEnabled == nil || *c.HTTPEnabled }

func (c *Config) Validate() error {
	if c == nil || c.ContractName != Name || c.Network != Network {
		return fmt.Errorf("only fresh mainnet/main is supported")
	}
	addresses := []string{c.AdminAddress}
	if c.HTTPActive() {
		addresses = append(addresses, c.AuthorizedKey)
	} else if c.AuthorizedKey != "" {
		return fmt.Errorf("publisher-only config must omit the HTTP caller")
	}
	for _, v := range addresses {
		b, err := hex.DecodeString(strings.TrimPrefix(v, "0x"))
		if !strings.HasPrefix(v, "0x") || err != nil || len(b) != 20 || bytes.Equal(b, make([]byte, 20)) || strings.EqualFold(v, LegacyOwner) {
			return fmt.Errorf("fresh nonzero admin and caller addresses are required")
		}
	}
	if strings.EqualFold(c.AdminAddress, c.AuthorizedKey) {
		return fmt.Errorf("automatic caller must be separate from Trezor admin")
	}
	b, err := hex.DecodeString(c.OraclePubkey)
	if err != nil || len(b) != 32 || c.OraclePubkey != strings.ToLower(c.OraclePubkey) || c.OraclePubkey == LegacyOracle {
		return fmt.Errorf("fresh mainnet oracle public key required")
	}
	if _, err = schnorr.ParsePubKey(b); err != nil {
		return fmt.Errorf("invalid oracle public key")
	}
	if err = dc.ValidateSchnorrPubkeyNotRevoked(c.OraclePubkey); err != nil {
		return err
	}
	u, err := url.Parse(c.RelayURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("mainnet relay must be an HTTPS origin")
	}
	for _, part := range []string{"alpha", "mutiny", "testnet", "localhost", "staging"} {
		if strings.Contains(strings.ToLower(u.Hostname()), part) {
			return fmt.Errorf("legacy/test relay is not a mainnet relay")
		}
	}
	if c.MaxFeedAgeSeconds <= 0 || c.MaxFeedAgeSeconds > 3900 {
		return fmt.Errorf("feed freshness must be in 1..3900 seconds")
	}
	t, err := c.Terms()
	if err != nil {
		return err
	}
	if (t.Maximum-t.Minimum)/t.Step+1 > MaxContracts {
		return fmt.Errorf("bucket range exceeds CRE publication budget")
	}
	return nil
}

func (c *Config) Shared() *shared.Config {
	return &shared.Config{Network: Network, RelayURL: c.RelayURL, AuthorizedKey: c.AuthorizedKey, CronSchedule: "0 * * * * *", RateMin: c.RateMin, RateMax: c.RateMax, StepSize: c.StepSize, LiquidationThold: c.LiquidationThold, EnablePriceAdjustment: false}
}
