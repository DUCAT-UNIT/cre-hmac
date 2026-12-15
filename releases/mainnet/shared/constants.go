package shared

const (
	// Threshold validation
	MinThresholdDistance = 0.01
	MaxQuoteAge          = 60
	MaxPriceValue        = 4294967295
	MaxDomainLength      = 253

	// Price bounds (BTC/USD)
	MinReasonablePrice = 1000.0
	MaxReasonablePrice = 1000000.0

	// Price adjustment bounds (H5).
	// The dev price-adjustment control can shift the published price by a
	// percentage. These cap how far it may move from the real Chainlink price so
	// a single (compromised or fat-fingered) control event cannot pin the oracle
	// arbitrarily far from market — which would let it drive unfair liquidations.
	// Enforced both when SETTING an adjustment (request validation) and when
	// APPLYING one (defense in depth, since the apply path must not trust the
	// control event's pct).
	MaxAdjustmentPct         = 50.0  // +50% ceiling
	MinAdjustmentPct         = -50.0 // -50% floor
	MaxAdjustmentDurationMin = 5     // 5 min max — a price override that drives liquidations must be short-lived

	// Price staleness (H5/H3). Max allowed skew (seconds) between the report's
	// signed observations timestamp and the server time. A report whose signed
	// timestamp is older than this is rejected (not just warned) — a stale or
	// replayed report must not drive liquidations.
	MaxPriceStalenessSec = 300 // 5 minutes

	// Batch limits. Evaluation performs one outbound relay read per unique hash,
	// in addition to price retries, adjustment lookup, breach publication, and an
	// optional callback. Fourteen keeps the worst case within CRE's 20-call cap.
	MaxBatchSize        = 14
	MaxParallelRequests = 14

	// Nostr event kinds (must match client-sdk query kinds)
	NostrEventKindThresholdCommitment = 30078 // Legacy, kept for adjustment control events
	NostrEventKindContract            = 30000 // Active price contracts
	NostrEventKindBreach              = 1000  // Breached price contracts (thold_key revealed)

	// Data sources
	OriginChainlinkDataStream  = "chainlink_data_stream"
	OriginChainlinkOnchainFeed = "chainlink_onchain_feed"

	// Price sources (Config.PriceSource).
	//   data_streams → Chainlink Data Streams over HTTPS (HMAC auth + DON-signature verification)
	//   onchain      → Chainlink Data Feed aggregator read on-chain via the CRE EVM capability
	PriceSourceDataStreams = "data_streams"
	PriceSourceOnchain     = "onchain"

	// On-chain feed consumer bounds.
	//
	// OnchainMaxFutureSkewSec is how far a round's updatedAt may exceed the
	// timestamp of the block it was read at. On a consistent chain an answer can
	// never be newer than the block it was read from, so this only absorbs small
	// provider inconsistencies; it is deliberately tight.
	//
	// OnchainMinStalenessSec / OnchainMaxStalenessSec bound the configurable
	// max_staleness_sec: it must at least cover a feed heartbeat plus grace
	// (BTC/USD on Ethereum mainnet heartbeats hourly), and must never be so
	// large that a dead feed keeps driving liquidations for a day.
	OnchainMaxFutureSkewSec = 30
	// A recent round relative to an old chain head is still stale in real time.
	// Leave two minutes of the wallet's five-minute window for publication.
	OnchainMaxBlockAgeSec = 180
	// CRE's chain-read quota is independent of the enclave HTTP quota. Reserve
	// a complete four-read attempt before starting, including across retries.
	OnchainMaxReadCalls    = 15
	OnchainReadsPerAttempt = 4
	OnchainMinStalenessSec = 60
	OnchainMaxStalenessSec = 86400

	// Shape bounds for onchain_feed identity checks.
	MaxFeedDescriptionLength = 64
	MaxFeedDecimals          = 18

	// Event states
	EventTypeActive = "active"
	EventTypeBreach = "breach"

	// Hash lengths (hex-encoded)
	TholdHashLength     = 40
	CommitHashLength    = 64
	ContractIDLength    = 64
	TholdKeyLength      = 64
	OracleSigLength     = 128
	SchnorrPubkeyLength = 64
)
