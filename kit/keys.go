// Package kit locks files into an encrypted kit and unlocks them again.
//
// Locking needs only the public lock key, which is derived from the split
// secret and kept in the owner's ledger, so new kits can be made without
// gathering any shares. Unlocking needs the secret, rebuilt from k shares.
//
// The cipher suite is HPKE (RFC 9180) with the hybrid ML-KEM-768 + X25519
// KEM, HKDF-SHA256 and AES-256-GCM: it stays secure as long as either
// ML-KEM or X25519 does, so a future quantum computer alone does not break
// it. The files themselves are a zip archive encrypted in 64 KiB chunks with
// AES-256-GCM under a fresh random key per kit.
package kit

import (
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"fmt"

	"share-checkin/share"
)

var (
	suiteKEM  = hpke.MLKEM768X25519()
	suiteKDF  = hpke.HKDFSHA256()
	suiteAEAD = hpke.AES256GCM()
)

const kemSeedLabel = "share-checkin v1 kem-ikm"

// UnlockKey derives the kit decryption key from the split secret:
// HPKE DeriveKeyPair(HKDF-SHA256(secret, salt = set ID, info = label)).
func UnlockKey(secret []byte, setID [share.SetIDSize]byte) (hpke.PrivateKey, error) {
	ikm, err := hkdf.Key(sha256.New, secret, setID[:], kemSeedLabel, 32)
	if err != nil {
		return nil, fmt.Errorf("kit: deriving key material: %w", err)
	}
	defer clear(ikm)
	k, err := suiteKEM.DeriveKeyPair(ikm)
	if err != nil {
		return nil, fmt.Errorf("kit: deriving key pair: %w", err)
	}
	return k, nil
}

// LockKey returns the public lock key for a secret, as bytes to store.
func LockKey(secret []byte, setID [share.SetIDSize]byte) ([]byte, error) {
	k, err := UnlockKey(secret, setID)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// ParseLockKey checks and parses a stored lock key.
func ParseLockKey(b []byte) (hpke.PublicKey, error) {
	pk, err := suiteKEM.NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("kit: invalid lock key: %w", err)
	}
	return pk, nil
}
