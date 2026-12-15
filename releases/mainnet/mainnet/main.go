//go:build wasip1 && !mainnet_preflight && !mainnet_bootstrap

// Fresh mainnet only. The signing key is recovered inside the TEE from the
// owner-approved enclave-generated Vault ciphertext. There is no host fallback.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"ducat/internal/mainnetoracle"
	"ducat/shared"
	"github.com/smartcontractkit/cre-sdk-go/capabilities/networking/http"
	"github.com/smartcontractkit/cre-sdk-go/capabilities/scheduler/cron"
	"github.com/smartcontractkit/cre-sdk-go/cre"
	"github.com/smartcontractkit/cre-sdk-go/cre/wasm"
)

type request struct {
	Action    string                  `json:"action"`
	Threshold uint32                  `json:"thold_price,omitempty"`
	Contracts []shared.CommittedQuote `json:"contracts,omitempty"`
}

func onCron(c *mainnetoracle.Config, r cre.TeeRuntime, _ *cron.Payload) (any, error) {
	p, err := mainnetoracle.ReadPrice(c, chain{r}, r.Now().Unix())
	if err != nil {
		return nil, err
	}
	err = mainnetoracle.Publish(c, vaultCustody{runtime: r, secretID: mainnetSecretID}, &relay{runtime: r, url: c.RelayURL}, p, func() int64 { return r.Now().Unix() })
	if err != nil {
		return nil, err
	}
	r.Logger().Info("MAINNET_PUBLICATION_COMPLETE", "base_price", p.Dollars, "base_stamp", p.Stamp, "oracle_pubkey", c.OraclePubkey)
	return map[string]any{"published": true, "base_stamp": p.Stamp}, nil
}

func onHTTP(c *mainnetoracle.Config, r cre.TeeRuntime, p *http.Payload) (any, error) {
	if !c.HTTPActive() {
		return nil, fmt.Errorf("HTTP actions are disabled for this release")
	}
	if p == nil || len(p.Input) > 65536 {
		return nil, fmt.Errorf("invalid request size")
	}
	d := json.NewDecoder(bytes.NewReader(p.Input))
	d.DisallowUnknownFields()
	var q request
	if err := d.Decode(&q); err != nil {
		return nil, fmt.Errorf("invalid request")
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("trailing request data")
	}
	relay := &relay{runtime: r, url: c.RelayURL}
	switch q.Action {
	case "quote":
		if q.Threshold == 0 || len(q.Contracts) != 0 {
			return nil, fmt.Errorf("quote requires one exact ladder threshold")
		}
		_, events, err := mainnetoracle.CompleteQuote(c, relay, r.Now().Unix())
		if err != nil {
			return nil, err
		}
		for _, e := range events {
			var contract shared.CommittedQuote
			if json.Unmarshal([]byte(e.Content), &contract) == nil && contract.TholdPrice == int64(q.Threshold) {
				return e, nil
			}
		}
		return nil, fmt.Errorf("threshold is absent from the published ladder")
	case "evaluate":
		if q.Threshold != 0 || len(q.Contracts) == 0 || len(q.Contracts) > 14 {
			return nil, fmt.Errorf("evaluate requires 1..14 original contracts")
		}
		return mainnetoracle.Evaluate(c, vaultCustody{runtime: r, secretID: mainnetSecretID}, relay, q.Contracts, func() int64 { return r.Now().Unix() })
	default:
		return nil, fmt.Errorf("supported actions: quote, evaluate")
	}
}

func InitWorkflow(c *mainnetoracle.Config, _ *slog.Logger, _ cre.SecretsProvider) (cre.Workflow[*mainnetoracle.Config], error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.OraclePubkey == disposableOraclePubkey {
		return nil, fmt.Errorf("disposable test key cannot be the production oracle")
	}
	tee := cre.OneOfTees{cre.Nitro{Regions: []cre.NitroRegion{cre.NitroUsWest2}}}
	workflow := cre.Workflow[*mainnetoracle.Config]{
		cre.HandlerInTee(cron.Trigger(&cron.Config{Schedule: "0 * * * * *"}), onCron, tee),
	}
	if c.HTTPActive() {
		workflow = append(workflow, cre.HandlerInTee(http.Trigger(&http.Config{AuthorizedKeys: []*http.AuthorizedKey{{Type: http.KeyType_KEY_TYPE_ECDSA_EVM, PublicKey: c.AuthorizedKey}}}), onHTTP, tee))
	}
	return workflow, nil
}

func main() { wasm.NewRunner(mainnetoracle.Parse).Run(InitWorkflow) }
