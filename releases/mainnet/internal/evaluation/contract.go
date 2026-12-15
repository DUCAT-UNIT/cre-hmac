// Package evaluation verifies original vault commitments independently of relay
// retention. It deliberately does not apply quote freshness to the old contract.
package evaluation

import (
	"fmt"
	"math"

	"ducat/crypto"
	"ducat/shared"
)

// Reconstruct authenticates the original contract before any breach decision.
// The current observation timestamp only rejects future commitments; an old
// signed commitment remains valid for the lifetime of its vault.
func Reconstruct(q shared.CommittedQuote, network, pubkey, identifier string, currentStamp int64) (shared.CommittedQuote, error) {
	if q.ChainNetwork != network || q.OraclePubkey != pubkey {
		return q, fmt.Errorf("contract oracle or network does not match this deployment")
	}
	for _, value := range []int64{q.BasePrice, q.BaseStamp, q.TholdPrice} {
		if value <= 0 || value > math.MaxUint32 {
			return q, fmt.Errorf("contract price and timestamp fields must be positive uint32 values")
		}
	}
	if q.BaseStamp > currentStamp+5 {
		return q, fmt.Errorf("quote timestamp is in the future")
	}
	if !shared.IsValidTholdHash(q.TholdHash) || !shared.IsValidOracleSig(q.OracleSig) {
		return q, fmt.Errorf("invalid contract hash or signature encoding")
	}
	commit, err := crypto.GetPriceCommitHash(crypto.PriceObservation{
		OraclePubkey: pubkey, ChainNetwork: network,
		BasePrice: uint32(q.BasePrice), BaseStamp: uint32(q.BaseStamp),
	}, uint32(q.TholdPrice))
	if err != nil {
		return q, err
	}
	id, err := crypto.GetPriceContractID(commit, q.TholdHash)
	if err != nil {
		return q, err
	}
	if (q.CommitHash != "" && q.CommitHash != commit) || (q.ContractID != "" && q.ContractID != id) {
		return q, fmt.Errorf("contract commitment or ID mismatch")
	}
	if identifier != q.TholdHash && identifier != commit && identifier != id {
		return q, fmt.Errorf("contract does not match requested identifier")
	}
	q.CommitHash, q.ContractID = commit, id
	if q.TholdKey != nil && *q.TholdKey == "" {
		return q, fmt.Errorf("empty revealed threshold key")
	}
	err = crypto.VerifyPriceContract(&crypto.PriceContract{
		BasePrice: uint32(q.BasePrice), BaseStamp: uint32(q.BaseStamp),
		TholdPrice: uint32(q.TholdPrice), ChainNetwork: q.ChainNetwork,
		OraclePubkey: q.OraclePubkey, OracleSig: q.OracleSig,
		CommitHash: commit, ContractID: id, TholdHash: q.TholdHash, TholdKey: q.TholdKey,
	})
	return q, err
}

// Evaluate authenticates first and reveals only below the signed threshold.
// A previously revealed, valid key remains usable even if price later recovers.
func Evaluate(q shared.CommittedQuote, network, pubkey, identifier string, stamp int64, price float64, privateKey string) (shared.CommittedQuote, error) {
	q, err := Reconstruct(q, network, pubkey, identifier, stamp)
	if err != nil {
		return q, err
	}
	if math.IsNaN(price) || math.IsInf(price, 0) || price <= 0 || price > math.MaxUint32 {
		return q, fmt.Errorf("invalid current price")
	}
	if q.TholdKey != nil || price >= float64(q.TholdPrice) {
		return q, nil
	}
	key, err := crypto.GetTholdKey(privateKey, q.CommitHash)
	if err != nil {
		return q, err
	}
	if err := crypto.VerifyThresholdCommitment(key, q.TholdHash); err != nil {
		return q, fmt.Errorf("regenerated threshold key does not match original commitment")
	}
	q.TholdKey = &key
	return q, nil
}
