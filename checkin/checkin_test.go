package checkin

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"share-checkin/share"
)

func sampleShare() share.Share {
	s := share.Share{Epoch: 1, Threshold: 2, Total: 3, Index: 2}
	for i := range s.SetID {
		s.SetID[i] = byte(i)
	}
	for i := range s.Value {
		s.Value[i] = byte(0x20 + i)
	}
	return s
}

// The truncation must match RFC 4226, Appendix D (HOTP with HMAC-SHA1,
// secret "12345678901234567890", counters 0 to 9).
func TestTruncateMatchesRFC4226(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489"}
	for counter, code := range want {
		mac := hmac.New(sha1.New, []byte("12345678901234567890"))
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], uint64(counter))
		mac.Write(c[:])
		if got := truncate(mac.Sum(nil), 6); got != code {
			t.Errorf("counter %d: got %s, want %s", counter, got, code)
		}
	}
}

// refHKDF is RFC 5869 written out by hand (one or two output blocks), as an
// independent reference for the standard library call.
func refHKDF(ikm, salt, info []byte, length int) []byte {
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)
	var okm, prev []byte
	for i := byte(1); len(okm) < length; i++ {
		exp := hmac.New(sha256.New, prk)
		exp.Write(prev)
		exp.Write(info)
		exp.Write([]byte{i})
		prev = exp.Sum(nil)
		okm = append(okm, prev...)
	}
	return okm[:length]
}

// RFC 5869, test case 1. Checks the reference implementation itself.
func TestReferenceHKDFMatchesRFC5869(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	if got := hex.EncodeToString(refHKDF(ikm, salt, info, 42)); got != want {
		t.Fatalf("reference HKDF = %s, want %s", got, want)
	}
	std, err := hkdf.Key(sha256.New, ikm, salt, string(info), 42)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(std) != want {
		t.Fatal("standard library HKDF disagrees with RFC 5869")
	}
}

// The whole check-in, recomputed step by step from the written
// specification (docs/DESIGN.md) with the reference HKDF.
func TestAnswerMatchesSpecification(t *testing.T) {
	s := sampleShare()
	info := append([]byte("share-checkin v1 check-key\x00"), 0, 0, 0, 1, 2)
	key := refHKDF(s.Bytes(), s.SetID[:], info, 32)

	k, err := DeriveKey(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k[:], key) {
		t.Fatal("DeriveKey disagrees with the specification")
	}

	challenge := "1234567897" // 123456789 plus Luhn check digit 7
	msg := append([]byte("share-checkin v1 response\x00"), s.SetID[:]...)
	msg = append(msg, 0, 0, 0, 1, 2)
	msg = append(msg, challenge...)
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	want := truncate(mac.Sum(nil), 6)

	got, err := Answer(s, "123-456-7897")
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Answer = %s, specification gives %s", got, want)
	}
}

func TestVerify(t *testing.T) {
	s := sampleShare()
	k, err := DeriveKey(s)
	if err != nil {
		t.Fatal(err)
	}
	c := ContextOf(s)
	const challenge = "1234567897"
	code, err := Answer(s, challenge)
	if err != nil {
		t.Fatal(err)
	}
	for _, typed := range []string{code, FormatResponse(code), " " + code[:3] + "-" + code[3:] + " "} {
		ok, err := Verify(k, c, challenge, typed)
		if err != nil || !ok {
			t.Errorf("Verify(%q) = %v, %v; want true", typed, ok, err)
		}
	}
	wrong := []string{"", "12345", "1234567", "abcdef", flipDigit(code)}
	for _, typed := range wrong {
		if ok, _ := Verify(k, c, challenge, typed); ok {
			t.Errorf("Verify accepted wrong code %q", typed)
		}
	}
	if _, err := Verify(k, c, "1234567890", code); !errors.Is(err, ErrBadChallenge) {
		t.Errorf("Verify with a mistyped challenge: error = %v, want ErrBadChallenge", err)
	}
}

func flipDigit(code string) string {
	d := (code[0]-'0'+1)%10 + '0'
	return string(d) + code[1:]
}

// Every input to the key and the answer must matter.
func TestEverythingIsBoundIn(t *testing.T) {
	const challenge = "1234567897"
	base, err := Answer(sampleShare(), challenge)
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*share.Share){
		"set ID": func(s *share.Share) { s.SetID[0] ^= 1 },
		"epoch":  func(s *share.Share) { s.Epoch = 2 },
		"index":  func(s *share.Share) { s.Index = 3 },
		"value":  func(s *share.Share) { s.Value[31] ^= 1 },
	}
	for name, change := range changes {
		s := sampleShare()
		change(&s)
		got, err := Answer(s, challenge)
		if err != nil {
			t.Fatal(err)
		}
		// Each comparison has a one-in-a-million chance of a false alarm,
		// but the inputs are fixed, so the result never changes between runs.
		if got == base {
			t.Errorf("changing the %s did not change the answer", name)
		}
	}
	other, err := Answer(sampleShare(), "9876543217")
	if err != nil {
		t.Fatal(err)
	}
	if other == base {
		t.Error("a different challenge gave the same answer")
	}
}

func TestDeriveKeyRejectsInvalidShare(t *testing.T) {
	s := sampleShare()
	s.Index = 0
	if _, err := DeriveKey(s); !errors.Is(err, share.ErrInvalid) {
		t.Errorf("error = %v, want share.ErrInvalid", err)
	}
}

func TestSecretFingerprint(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 32)
	id := sampleShare().SetID
	a, err := SecretFingerprint(secret, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != FingerprintSize {
		t.Fatalf("fingerprint is %d bytes", len(a))
	}
	if !bytes.Equal(a, refHKDF(secret, id[:], []byte("share-checkin v1 secret-fingerprint"), 8)) {
		t.Error("fingerprint disagrees with the specification")
	}
	secret[0] ^= 1
	b, _ := SecretFingerprint(secret, id)
	if bytes.Equal(a, b) {
		t.Error("different secrets gave the same fingerprint")
	}
}

func TestLuhn(t *testing.T) {
	// The standard example: 7992739871 has check digit 3.
	if d := luhnCheckDigit("7992739871"); d != 3 {
		t.Errorf("luhnCheckDigit(7992739871) = %d, want 3", d)
	}
	if d := luhnCheckDigit("123456789"); d != 7 {
		t.Errorf("luhnCheckDigit(123456789) = %d, want 7", d)
	}
}

func TestNewChallenge(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		c, err := NewChallenge()
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != ChallengeDigits {
			t.Fatalf("challenge %q has %d digits", c, len(c))
		}
		if _, err := NormalizeChallenge(c); err != nil {
			t.Fatalf("fresh challenge %q is invalid: %v", c, err)
		}
		seen[c] = true
	}
	// 1000 draws from a billion: a repeat has odds of about 1 in 2000.
	if len(seen) < 998 {
		t.Errorf("only %d distinct challenges in 1000", len(seen))
	}
}

// The check digit must catch every single-digit typo.
func TestChallengeTyposAreCaught(t *testing.T) {
	const c = "1234567897"
	for i := 0; i < len(c); i++ {
		for d := byte('0'); d <= '9'; d++ {
			if d == c[i] {
				continue
			}
			typo := c[:i] + string(d) + c[i+1:]
			if _, err := NormalizeChallenge(typo); !errors.Is(err, ErrBadChallenge) {
				t.Errorf("typo %s was not caught", typo)
			}
		}
	}
}

func TestNormalizeChallenge(t *testing.T) {
	for _, in := range []string{"1234567897", "123-456-7897", " 123 456 7897 "} {
		got, err := NormalizeChallenge(in)
		if err != nil || got != "1234567897" {
			t.Errorf("NormalizeChallenge(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "123456789", "12345678970", "12345678a7", "１２３４５６７８９７"} {
		if _, err := NormalizeChallenge(in); !errors.Is(err, ErrBadChallenge) {
			t.Errorf("NormalizeChallenge(%q) accepted bad input", in)
		}
	}
	if got := FormatChallenge("1234567897"); got != "123-456-7897" {
		t.Errorf("FormatChallenge = %q", got)
	}
	if got := FormatResponse("123456"); got != "123 456" {
		t.Errorf("FormatResponse = %q", got)
	}
	if !strings.Contains(FormatChallenge("12"), "12") {
		t.Error("FormatChallenge should leave odd input alone")
	}
}
