//go:build wasip1

package main

import (
	"fmt"

	dc "ducat/crypto"
	"ducat/internal/mainnetcustody"
	"ducat/internal/mainnetoracle"
	"github.com/smartcontractkit/cre-sdk-go/cre"
)

const mainnetSecretID = mainnetcustody.SecretID
const disposableOraclePubkey = "780f10a2e36f62ca5f74afc30e8a6a1ba9191d36164d75ed52bd41dddc01c9f2"

// vaultCustody is used only from a TEE handler. The attested runtime binds Vault
// retrieval to the workflow owner and decrypts returned shares in the enclave.
// Provisioning must separately verify the enclave-generated ciphertext and its
// owner-approved import. The public Config pins the recovered signing identity.
type vaultCustody struct {
	runtime  cre.TeeRuntime
	secretID string
}

func (v vaultCustody) Load() (*dc.KeyDerivation, error) {
	if v.runtime == nil || v.secretID == "" {
		return nil, mainnetoracle.ErrCustodyUnavailable
	}
	s, err := v.runtime.GetSecret(&cre.SecretRequest{Id: v.secretID, Namespace: "main"}).Await()
	if err != nil || s == nil {
		return nil, mainnetoracle.ErrCustodyUnavailable
	}
	defer func() { s.Value = "" }()
	if s.Id != v.secretID || s.Namespace != "main" || len(s.Value) != 64 {
		return nil, fmt.Errorf("invalid protected mainnet key response")
	}
	material, err := dc.DeriveKeys(s.Value)
	if err != nil {
		return nil, fmt.Errorf("invalid protected mainnet key")
	}
	return material, nil
}
