package ledger

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// An encrypted ledger is a small JSON envelope:
//
//	{"format": "share-checkin-ledger-encrypted", "version": 1,
//	 "set": "<set label>", "keyId": "<8 hex digits>",
//	 "nonce": "<base64>", "ciphertext": "<base64>"}
//
// The ciphertext is the plain ledger JSON sealed with AES-256-GCM under
// HKDF-SHA256(ledger key, info "share-checkin v1 ledger-encryption"), with a
// fresh random nonce on every save. The envelope's other fields are the
// additional data, so changing any of them makes the ledger fail to open.
// The key ID lets a wrong key file be named as such instead of failing as
// "damaged".
const (
	encryptedFormat  = "share-checkin-ledger-encrypted"
	encryptedVersion = 1
	encryptionLabel  = "share-checkin v1 ledger-encryption"
	keyIDLabel       = "share-checkin v1 ledger-key-id"

	// KeyTextPrefix starts the text form of a ledger key.
	KeyTextPrefix = "SLK1"
	keyMagic      = "SK"
	keyVersion    = 1
	keyChecksum   = 4
)

var (
	// ErrNeedKey is returned when loading an encrypted ledger without a key.
	ErrNeedKey = errors.New("ledger: this ledger is encrypted; give its key file with -key or the SHARE_CHECKIN_KEY environment variable")
	// ErrWrongKey is returned when the key file belongs to another ledger.
	ErrWrongKey = errors.New("ledger: this key file belongs to a different ledger")
	// ErrDamaged is returned when an encrypted ledger fails to verify.
	ErrDamaged = errors.New("ledger: the ledger is damaged or has been changed")
	// ErrBadKeyFile is returned for key files that fail to parse.
	ErrBadKeyFile = errors.New("ledger: not a valid ledger key file")
	// ErrPlainWithKey is returned when a key is given but the ledger file is
	// not encrypted: it may have been replaced. A genuine plain ledger from
	// an earlier version loads without a key and can be converted with
	// encrypt-ledger.
	ErrPlainWithKey = errors.New("ledger: a key was given but this ledger is not encrypted; it may have been replaced. " +
		"If it is an old unencrypted ledger of yours, run encrypt-ledger on it (without a key)")
)

// Key is a ledger key: 256 random bits that encrypt the ledger. It can't
// open kits or rebuild the split secret.
type Key [32]byte

// NewKey returns a fresh random ledger key.
func NewKey() Key {
	var k Key
	rand.Read(k[:])
	return k
}

func (k Key) id() string {
	sum := sha256.Sum256(append([]byte(keyIDLabel), k[:]...))
	return hex.EncodeToString(sum[:4])
}

var keyB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Text returns the key as text: "SLK1-" and base32 in groups of five, with
// a checksum against typos.
func (k Key) Text() string {
	b := append([]byte(keyMagic), keyVersion)
	b = append(b, k[:]...)
	sum := sha256.Sum256(b)
	b = append(b, sum[:keyChecksum]...)
	enc := keyB32.EncodeToString(b)
	var sb strings.Builder
	sb.WriteString(KeyTextPrefix)
	for i := 0; i < len(enc); i += 5 {
		sb.WriteByte('-')
		sb.WriteString(enc[i:min(i+5, len(enc))])
	}
	return sb.String()
}

// ParseKeyText parses the text form of a key, ignoring case, dashes and
// whitespace.
func ParseKeyText(t string) (Key, error) {
	var k Key
	clean := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, strings.ToUpper(t))
	if !strings.HasPrefix(clean, KeyTextPrefix) {
		return k, fmt.Errorf("%w: it should start with %s", ErrBadKeyFile, KeyTextPrefix)
	}
	b, err := keyB32.DecodeString(clean[len(KeyTextPrefix):])
	if err != nil || len(b) != len(keyMagic)+1+len(k)+keyChecksum {
		return k, fmt.Errorf("%w: wrong length or characters", ErrBadKeyFile)
	}
	body, check := b[:len(b)-keyChecksum], b[len(b)-keyChecksum:]
	if sum := sha256.Sum256(body); !bytes.Equal(sum[:keyChecksum], check) {
		return k, fmt.Errorf("%w: checksum does not match (damaged or mistyped)", ErrBadKeyFile)
	}
	if string(body[:len(keyMagic)]) != keyMagic || body[len(keyMagic)] != keyVersion {
		return k, fmt.Errorf("%w: unsupported key format", ErrBadKeyFile)
	}
	copy(k[:], body[len(keyMagic)+1:])
	return k, nil
}

// FormatKeyFile renders a ledger key as a text file for its owner.
func FormatKeyFile(k Key, setLabel string) string {
	return fmt.Sprintf(`SHARE-CHECKIN LEDGER KEY
(proof of concept: do not use for real secrets)

Set:  %s

This key opens your ledger: your private record of holders, check-ins and
kits. Keep it apart from the ledger, for example on a USB stick, in a
password manager, or printed. It can't open your kits or rebuild your key.
If you lose it, "share-checkin rebuild-ledger" can make a new ledger from
enough shares.

%s
`, setLabel, k.Text())
}

// ReadKeyFile reads a key file (or a file holding just the key text).
func ReadKeyFile(path string) (Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(l), KeyTextPrefix+"-") {
			k, err := ParseKeyText(l)
			if err != nil {
				return Key{}, fmt.Errorf("%s: %w", path, err)
			}
			return k, nil
		}
	}
	return Key{}, fmt.Errorf("%s: %w: no line starting with %s-", path, ErrBadKeyFile, KeyTextPrefix)
}

type envelope struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Set        string `json:"set"`
	KeyID      string `json:"keyId"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func (e *envelope) additionalData() []byte {
	return fmt.Appendf(nil, "%s\x00%d\x00%s\x00%s", e.Format, e.Version, e.Set, e.KeyID)
}

func ledgerCipher(k *Key) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, k[:], nil, encryptionLabel, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealLedger(plain []byte, k *Key, setLabel string) ([]byte, error) {
	g, err := ledgerCipher(k)
	if err != nil {
		return nil, err
	}
	e := envelope{Format: encryptedFormat, Version: encryptedVersion, Set: setLabel, KeyID: k.id()}
	e.Nonce = make([]byte, g.NonceSize())
	rand.Read(e.Nonce)
	e.Ciphertext = g.Seal(nil, e.Nonce, plain, e.additionalData())
	return json.MarshalIndent(e, "", "  ")
}

func openLedger(data []byte, k *Key) ([]byte, error) {
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDamaged, err)
	}
	if e.Version != encryptedVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalid, e.Version)
	}
	if k == nil {
		return nil, ErrNeedKey
	}
	if e.KeyID != k.id() {
		return nil, ErrWrongKey
	}
	g, err := ledgerCipher(k)
	if err != nil {
		return nil, err
	}
	if len(e.Nonce) != g.NonceSize() {
		return nil, ErrDamaged
	}
	plain, err := g.Open(nil, e.Nonce, e.Ciphertext, e.additionalData())
	if err != nil {
		return nil, ErrDamaged
	}
	return plain, nil
}
