package mainnetoracle

import (
	"errors"

	dc "ducat/crypto"
)

// No signing fallback is allowed if confidential Vault retrieval is unavailable.
// The mainnet WASI adapter supplies the verified owner-bound secret in the TEE.
var ErrCustodyUnavailable = errors.New("mainnet oracle key is unavailable from confidential Vault retrieval")

// NativeCustody's zero value is a fail-closed provider for offline checks.
type NativeCustody struct{}

func (NativeCustody) Load() (*dc.KeyDerivation, error) { return nil, ErrCustodyUnavailable }
