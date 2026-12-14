package kit

import (
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"

	"share-checkin/share"
)

// Kits are signed with ML-DSA-65 (FIPS 204), a post-quantum signature
// scheme. The signing key is derived from the split secret, like the lock
// key: the owner keeps its seed in the (encrypted) ledger so lock can sign
// without any shares, and whoever unlocks a kit has rebuilt the secret, so
// they derive the verification key themselves. No separate key has to be
// distributed or trusted.
//
// A kit made by someone who only has the public lock key fails
// verification and is refused.

const (
	signSeedLabel = "share-checkin v1 signing-seed"
	signContext   = "share-checkin v1 kit"
	signDigest    = "share-checkin v1 kit-digest"
	sigAlgMLDSA65 = 1 // the signature algorithm ID stored in kit headers
)

var sigParams = mldsa.MLDSA65()

// SignatureSize is the size of a kit signature.
var SignatureSize = sigParams.SignatureSize()

// ErrBadSignature is returned when a kit's signature doesn't verify: the
// kit was not made with this set's signing key, or has been altered.
var ErrBadSignature = errors.New("kit: this kit was not made by the owner of this set, or it has been changed")

// SigningSeed derives the 32-byte signing seed from the split secret:
// HKDF-SHA256(secret, salt = set ID, info = "share-checkin v1 signing-seed").
func SigningSeed(secret []byte, setID [share.SetIDSize]byte) ([]byte, error) {
	seed, err := hkdf.Key(sha256.New, secret, setID[:], signSeedLabel, mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("kit: deriving the signing seed: %w", err)
	}
	return seed, nil
}

// NewSigner returns the signing key for a seed.
func NewSigner(seed []byte) (*mldsa.PrivateKey, error) {
	k, err := mldsa.NewPrivateKey(sigParams, seed)
	if err != nil {
		return nil, fmt.Errorf("kit: invalid signing seed: %w", err)
	}
	return k, nil
}

// VerifyKey derives the verification key from the split secret.
func VerifyKey(secret []byte, setID [share.SetIDSize]byte) (*mldsa.PublicKey, error) {
	seed, err := SigningSeed(secret, setID)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	k, err := NewSigner(seed)
	if err != nil {
		return nil, err
	}
	return k.PublicKey(), nil
}

func signOptions() *mldsa.Options { return &mldsa.Options{Context: signContext} }
