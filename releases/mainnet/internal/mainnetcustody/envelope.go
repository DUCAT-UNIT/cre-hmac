// Package mainnetcustody constructs public, owner-bound bootstrap envelopes.
// Production Generate is called only by the dedicated CRE TEE bootstrap build.
package mainnetcustody

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	dc "ducat/crypto"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/smartcontractkit/tdh2/go/tdh2/tdh2easy"
)

const SecretID = "DUCAT_MAINNET_ORACLE_V1"
const Purpose = "ducat-mainnet-oracle-bootstrap-v1"

type Config struct {
	Owner          string `json:"owner"`
	VaultPublicKey string `json:"vault_public_key"`
	BootstrapID    string `json:"bootstrap_id"`
	GenerationSlot int64  `json:"generation_slot"`
}

type Envelope struct {
	Purpose        string `json:"purpose"`
	Owner          string `json:"owner"`
	SecretID       string `json:"secret_id"`
	Namespace      string `json:"namespace"`
	BootstrapID    string `json:"bootstrap_id"`
	GenerationSlot int64  `json:"generation_slot"`
	PublicKey      string `json:"public_key"`
	Ciphertext     string `json:"ciphertext"`
	Proof          string `json:"proof"`
}

func ownerLabel(owner string) ([32]byte, error) {
	var label [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(owner, "0x"))
	if err != nil || len(b) != 20 || !strings.HasPrefix(owner, "0x") || bytes.Equal(b, make([]byte, 20)) {
		return label, fmt.Errorf("invalid owner")
	}
	if strings.EqualFold(owner, "0x8b9eDA4BC340cD9daF11641C8162ec28f155D837") {
		return label, fmt.Errorf("legacy owner rejected")
	}
	copy(label[12:], b)
	return label, nil
}

func (c Config) Validate() error {
	if _, err := ownerLabel(c.Owner); err != nil {
		return err
	}
	if !regexp.MustCompile(`^mainnet-[A-Za-z0-9._-]{1,80}$`).MatchString(c.BootstrapID) {
		return fmt.Errorf("invalid mainnet bootstrap ID")
	}
	if c.GenerationSlot <= 0 || c.GenerationSlot%60 != 0 {
		return fmt.Errorf("generation slot must be a UTC minute")
	}
	b, err := hex.DecodeString(c.VaultPublicKey)
	if err != nil {
		return fmt.Errorf("invalid Vault public key")
	}
	var pk tdh2easy.PublicKey
	if pk.Unmarshal(b) != nil {
		return fmt.Errorf("invalid Vault public key")
	}
	return nil
}

func proofDigest(e Envelope) ([32]byte, error) {
	e.Proof = ""
	b, err := json.Marshal(e)
	return sha256.Sum256(append([]byte(Purpose+"\x00"), b...)), err
}

func Generate(c Config) (*Envelope, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	label, _ := ownerLabel(c.Owner)
	b, _ := hex.DecodeString(c.VaultPublicKey)
	var pk tdh2easy.PublicKey
	if err := pk.Unmarshal(b); err != nil {
		return nil, err
	}
	key, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, fmt.Errorf("enclave key generation failed")
	}
	defer key.Zero()
	secret := key.Serialize()
	defer clear(secret)
	if err = dc.ValidateOraclePrivateKeyNotRevoked(secret); err != nil {
		return nil, err
	}
	plain := make([]byte, 64)
	hex.Encode(plain, secret)
	defer clear(plain)
	cipher, err := tdh2easy.EncryptWithLabel(&pk, plain, label)
	if err != nil {
		return nil, fmt.Errorf("enclave encryption failed")
	}
	encoded, err := cipher.Marshal()
	if err != nil {
		return nil, fmt.Errorf("ciphertext encoding failed")
	}
	e := &Envelope{Purpose: Purpose, Owner: c.Owner, SecretID: SecretID, Namespace: "main", BootstrapID: c.BootstrapID, GenerationSlot: c.GenerationSlot, PublicKey: hex.EncodeToString(schnorr.SerializePubKey(key.PubKey())), Ciphertext: hex.EncodeToString(encoded)}
	digest, err := proofDigest(*e)
	if err != nil {
		return nil, err
	}
	sig, err := schnorr.Sign(key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("bootstrap proof failed")
	}
	e.Proof = hex.EncodeToString(sig.Serialize())
	if err = Verify(c, *e); err != nil {
		return nil, err
	}
	return e, nil
}

// Verify validates the public envelope. A separately verified DON report must
// also bind this exact envelope to the expected reviewed bootstrap workflow.
func Verify(c Config, e Envelope) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if e.Purpose != Purpose || e.Owner != c.Owner || e.SecretID != SecretID || e.Namespace != "main" || e.BootstrapID != c.BootstrapID || e.GenerationSlot != c.GenerationSlot {
		return fmt.Errorf("bootstrap identity mismatch")
	}
	label, _ := ownerLabel(c.Owner)
	pkBytes, _ := hex.DecodeString(c.VaultPublicKey)
	var pk tdh2easy.PublicKey
	if err := pk.Unmarshal(pkBytes); err != nil {
		return err
	}
	b, err := hex.DecodeString(e.Ciphertext)
	if err != nil {
		return fmt.Errorf("invalid ciphertext")
	}
	var cipher tdh2easy.Ciphertext
	if cipher.UnmarshalVerify(b, &pk) != nil || cipher.Label() != label {
		return fmt.Errorf("ciphertext or owner label invalid")
	}
	if e.PublicKey != strings.ToLower(e.PublicKey) || dc.ValidateSchnorrPubkeyNotRevoked(e.PublicKey) != nil {
		return fmt.Errorf("invalid public identity")
	}
	if e.PublicKey == "780f10a2e36f62ca5f74afc30e8a6a1ba9191d36164d75ed52bd41dddc01c9f2" || e.PublicKey == "a12736a47c9e8f20c863bff8c35fa7db2d79875e5812f419799da2e8ec7cd41e" {
		return fmt.Errorf("test or legacy oracle rejected")
	}
	pubBytes, err := hex.DecodeString(e.PublicKey)
	if err != nil {
		return err
	}
	pub, err := schnorr.ParsePubKey(pubBytes)
	if err != nil {
		return err
	}
	sigBytes, err := hex.DecodeString(e.Proof)
	if err != nil {
		return err
	}
	sig, err := schnorr.ParseSignature(sigBytes)
	if err != nil {
		return err
	}
	digest, err := proofDigest(e)
	if err != nil || !sig.Verify(digest[:], pub) {
		return fmt.Errorf("bootstrap proof invalid")
	}
	return nil
}
