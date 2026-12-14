// Package checkin implements share check-ins: a holder proves they still
// have a working share by answering a one-time challenge with a 6-digit code.
// The share never leaves the holder, and the key is never rebuilt.
//
// The owner keeps a check key for each share, derived one-way from the share
// with HKDF-SHA256. The holder's side derives the same key from the share
// itself. Both compute the answer as a truncated HMAC-SHA256 over the
// challenge, in the style of HOTP (RFC 4226) and OCRA (RFC 6287).
//
// Only symmetric primitives are used, so nothing here relies on maths a
// quantum computer is known to break.
package checkin

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"strings"

	"share-checkin/share"
)

const (
	// KeySize is the length of a check key.
	KeySize = 32
	// ResponseDigits is the length of a check-in answer.
	ResponseDigits = 6
	// FingerprintSize is the length of a secret fingerprint.
	FingerprintSize = 8

	checkKeyLabel    = "share-checkin v1 check-key"
	responseLabel    = "share-checkin v1 response"
	fingerprintLabel = "share-checkin v1 secret-fingerprint"
)

// Key is a per-share check key. It can confirm answers but can't be turned
// back into the share.
type Key [KeySize]byte

// Context identifies the share a check-in is about. It is bound into every
// answer, so an answer for one share is useless for any other.
type Context struct {
	SetID [share.SetIDSize]byte
	Epoch uint32
	Index byte
}

// ContextOf returns the check-in context of a share.
func ContextOf(s share.Share) Context {
	return Context{SetID: s.SetID, Epoch: s.Epoch, Index: s.Index}
}

// DeriveKey derives the check key of a share:
//
//	HKDF-SHA256(IKM = canonical share encoding, salt = set ID,
//	            info = "share-checkin v1 check-key" || 0x00 || epoch || index)
func DeriveKey(s share.Share) (Key, error) {
	var k Key
	if err := s.Validate(); err != nil {
		return k, err
	}
	info := append([]byte(checkKeyLabel), 0)
	info = binary.BigEndian.AppendUint32(info, s.Epoch)
	info = append(info, s.Index)
	out, err := hkdf.Key(sha256.New, s.Bytes(), s.SetID[:], string(info), KeySize)
	if err != nil {
		return k, fmt.Errorf("checkin: deriving check key: %w", err)
	}
	copy(k[:], out)
	clear(out)
	return k, nil
}

// Response computes the answer to a challenge:
//
//	HMAC-SHA256(key, "share-checkin v1 response" || 0x00 || set ID ||
//	            epoch || index || challenge digits)
//
// truncated to 6 decimal digits as in RFC 4226.
func Response(k Key, c Context, challenge string) (string, error) {
	digits, err := NormalizeChallenge(challenge)
	if err != nil {
		return "", err
	}
	msg := append([]byte(responseLabel), 0)
	msg = append(msg, c.SetID[:]...)
	msg = binary.BigEndian.AppendUint32(msg, c.Epoch)
	msg = append(msg, c.Index)
	msg = append(msg, digits...)

	mac := hmac.New(sha256.New, k[:])
	mac.Write(msg)
	return truncate(mac.Sum(nil), ResponseDigits), nil
}

// Answer is the holder's side of a check-in: derive the check key from the
// share and answer the challenge. The holder's page does the same.
func Answer(s share.Share, challenge string) (string, error) {
	k, err := DeriveKey(s)
	if err != nil {
		return "", err
	}
	return Response(k, ContextOf(s), challenge)
}

// Verify reports whether code is the right answer to challenge. It compares
// in constant time and accepts spaces or dashes inside the code.
func Verify(k Key, c Context, challenge, code string) (bool, error) {
	want, err := Response(k, c, challenge)
	if err != nil {
		return false, err
	}
	got := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1, nil
}

// FormatResponse groups an answer for reading aloud: "123456" -> "123 456".
func FormatResponse(code string) string {
	if len(code) != ResponseDigits {
		return code
	}
	return code[:3] + " " + code[3:]
}

// truncate turns a MAC into a decimal code with RFC 4226 "dynamic
// truncation": take 31 bits starting at the offset named by the low 4 bits of
// the last byte, then reduce modulo 10^digits.
func truncate(mac []byte, digits int) string {
	offset := mac[len(mac)-1] & 0x0f
	bin := uint32(mac[offset]&0x7f)<<24 |
		uint32(mac[offset+1])<<16 |
		uint32(mac[offset+2])<<8 |
		uint32(mac[offset+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// SecretFingerprint returns a short fingerprint of a split secret, so that a
// rebuilt secret can be confirmed without storing the secret itself. This is
// safe only because the secret is 256 random bits: with a guessable secret,
// the fingerprint would let anyone test guesses.
func SecretFingerprint(secret []byte, setID [share.SetIDSize]byte) ([]byte, error) {
	fp, err := hkdf.Key(sha256.New, secret, setID[:], fingerprintLabel, FingerprintSize)
	if err != nil {
		return nil, fmt.Errorf("checkin: fingerprinting secret: %w", err)
	}
	return fp, nil
}
