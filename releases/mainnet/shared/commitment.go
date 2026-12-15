package shared

// CommittedQuote contains the original signed vault price commitment.
// CommitHash and ContractID can be omitted: they are reconstructed from the
// OP_RETURN fields and the protocol's oracle and network configuration.
type CommittedQuote struct {
	ChainNetwork string  `json:"chain_network"`
	OraclePubkey string  `json:"oracle_pubkey"`
	BasePrice    int64   `json:"base_price"`
	BaseStamp    int64   `json:"base_stamp"`
	CommitHash   string  `json:"commit_hash,omitempty"`
	ContractID   string  `json:"contract_id,omitempty"`
	OracleSig    string  `json:"oracle_sig"`
	TholdHash    string  `json:"thold_hash"`
	TholdKey     *string `json:"thold_key"`
	TholdPrice   int64   `json:"thold_price"`
}

// ToPriceEvent converts to v2.5 PriceEvent format
func (p *CommittedQuote) ToPriceEvent(network string) *PriceEvent {
	origin := "cre"
	return &PriceEvent{
		SrvNetwork:   network,
		SrvPubkey:    p.OraclePubkey,
		QuoteOrigin:  origin,
		QuotePrice:   float64(p.BasePrice),
		QuoteStamp:   p.BaseStamp,
		LatestOrigin: origin,
		LatestPrice:  float64(p.BasePrice),
		LatestStamp:  p.BaseStamp,
		EventOrigin:  nil,
		EventPrice:   nil,
		EventStamp:   nil,
		EventType:    "active",
		TholdHash:    p.TholdHash,
		TholdKey:     p.TholdKey,
		TholdPrice:   float64(p.TholdPrice),
		IsExpired:    p.TholdKey != nil,
		ReqID:        p.CommitHash,
		ReqSig:       p.OracleSig,
	}
}
