// Package share defines the share format: one Shamir share of a 256-bit
// secret, plus what is needed to identify it, with a checksum against
// accidental damage and typos.
//
// The checksum is not a signature. It catches damage and typing mistakes,
// not deliberate tampering. Wrong shares are caught later, when the rebuilt
// secret fails to match its fingerprint.
package share

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// FormatVersion is the version byte of the binary encoding.
	FormatVersion = 1
	// SetIDSize is the length of the random set ID.
	SetIDSize = 16
	// ValueSize is the length of a share value: shares are always of a
	// 256-bit secret.
	ValueSize = 32

	checksumSize = 4
	// EncodedSize is the length of the binary encoding:
	// magic (2) + version (1) + set ID (16) + epoch (4) + threshold (1) +
	// total (1) + index (1) + value (32) + checksum (4).
	EncodedSize = 2 + 1 + SetIDSize + 4 + 1 + 1 + 1 + ValueSize + checksumSize

	// TextPrefix starts the text form of a share.
	TextPrefix = "SC1"
)

var magic = []byte("SC")

// ErrInvalid is returned for shares that fail to parse or validate.
var ErrInvalid = errors.New("share: invalid share")

// Share is one share of a split secret.
type Share struct {
	SetID     [SetIDSize]byte // random, shared by all shares of one split
	Epoch     uint32          // starts at 1; a reshare will increase it
	Threshold byte            // shares needed to rebuild the secret (k)
	Total     byte            // shares in the set (n)
	Index     byte            // this share's x-coordinate, 1..Total
	Value     [ValueSize]byte // the share itself
}

// Validate checks that the share's metadata is consistent.
func (s Share) Validate() error {
	switch {
	case s.Epoch == 0:
		return fmt.Errorf("%w: epoch must be at least 1", ErrInvalid)
	case s.Threshold < 2:
		return fmt.Errorf("%w: threshold must be at least 2", ErrInvalid)
	case s.Total < s.Threshold:
		return fmt.Errorf("%w: total %d is below threshold %d", ErrInvalid, s.Total, s.Threshold)
	case s.Index < 1 || s.Index > s.Total:
		return fmt.Errorf("%w: index %d outside 1..%d", ErrInvalid, s.Index, s.Total)
	}
	return nil
}

// Bytes returns the canonical binary encoding, including the checksum.
func (s Share) Bytes() []byte {
	b := make([]byte, 0, EncodedSize)
	b = append(b, magic...)
	b = append(b, FormatVersion)
	b = append(b, s.SetID[:]...)
	b = binary.BigEndian.AppendUint32(b, s.Epoch)
	b = append(b, s.Threshold, s.Total, s.Index)
	b = append(b, s.Value[:]...)
	sum := sha256.Sum256(b)
	return append(b, sum[:checksumSize]...)
}

// Parse decodes and validates the canonical binary encoding.
func Parse(b []byte) (Share, error) {
	if len(b) != EncodedSize {
		return Share{}, fmt.Errorf("%w: length %d, want %d", ErrInvalid, len(b), EncodedSize)
	}
	if !bytes.Equal(b[:2], magic) {
		return Share{}, fmt.Errorf("%w: not a share-checkin share", ErrInvalid)
	}
	if b[2] != FormatVersion {
		return Share{}, fmt.Errorf("%w: unsupported format version %d", ErrInvalid, b[2])
	}
	body, check := b[:EncodedSize-checksumSize], b[EncodedSize-checksumSize:]
	if sum := sha256.Sum256(body); !bytes.Equal(sum[:checksumSize], check) {
		return Share{}, fmt.Errorf("%w: checksum does not match (damaged or mistyped)", ErrInvalid)
	}

	var s Share
	off := 3
	copy(s.SetID[:], body[off:off+SetIDSize])
	off += SetIDSize
	s.Epoch = binary.BigEndian.Uint32(body[off:])
	off += 4
	s.Threshold, s.Total, s.Index = body[off], body[off+1], body[off+2]
	off += 3
	copy(s.Value[:], body[off:off+ValueSize])
	if err := s.Validate(); err != nil {
		return Share{}, err
	}
	return s, nil
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Text returns the share as text: "SC1-" followed by the base32 encoding in
// groups of five characters.
func (s Share) Text() string {
	enc := b32.EncodeToString(s.Bytes())
	var sb strings.Builder
	sb.WriteString(TextPrefix)
	for i := 0; i < len(enc); i += 5 {
		sb.WriteByte('-')
		sb.WriteString(enc[i:min(i+5, len(enc))])
	}
	return sb.String()
}

// ParseText parses the text form. It ignores case, dashes and whitespace.
func ParseText(t string) (Share, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, strings.ToUpper(t))
	if !strings.HasPrefix(clean, TextPrefix) {
		return Share{}, fmt.Errorf("%w: text does not start with %s", ErrInvalid, TextPrefix)
	}
	raw, err := b32.DecodeString(clean[len(TextPrefix):])
	if err != nil {
		return Share{}, fmt.Errorf("%w: not valid base32: %v", ErrInvalid, err)
	}
	return Parse(raw)
}

// SetLabel returns a short form of the set ID for people to compare,
// such as "3F9A-1C2E".
func (s Share) SetLabel() string {
	return SetLabel(s.SetID)
}

// SetLabel returns a short form of a set ID for people to compare.
func SetLabel(id [SetIDSize]byte) string {
	h := strings.ToUpper(hex.EncodeToString(id[:4]))
	return h[:4] + "-" + h[4:]
}

// FormatFile renders a share as a text file for its holder.
func FormatFile(s Share) string {
	return fmt.Sprintf(`SHARE-CHECKIN SHARE
(proof of concept: do not use for real secrets)

Set:      %s
Share:    %d of %d. Any %d shares together can rebuild the key.
Version:  %d. If you are given a newer version, destroy this one.

Keep this private. Nobody, including the person who gave it to you, will
ever ask you to send this share, type it into a website, or photograph it.
During a check-in you only read back a 6-digit code.

%s
`, s.SetLabel(), s.Index, s.Total, s.Threshold, s.Epoch, s.Text())
}

// ParseFile finds a share in a share file and parses it. It accepts the
// text file (a line starting with "SC1-") and the holder's HTML page.
func ParseFile(text string) (Share, error) {
	for line := range strings.SplitSeq(text, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(l), TextPrefix+"-") {
			return ParseText(l)
		}
	}
	if m := findEmbedded(text); m != "" {
		return ParseText(m)
	}
	return Share{}, fmt.Errorf("%w: no share (starting with %s-) found", ErrInvalid, TextPrefix)
}

// minEmbedded is the shortest run findEmbedded accepts. A real share's text
// is 123 characters; shorter runs are things like a "SC1-…" placeholder.
const minEmbedded = 100

// findEmbedded returns the first "SC1-..." run of base32 characters and
// dashes, long enough to be a share, anywhere in text (such as a holder's
// HTML page), or "".
func findEmbedded(text string) string {
	marker := TextPrefix + "-"
	for i := 0; i+len(marker) <= len(text); i++ {
		if text[i] != 'S' && text[i] != 's' {
			continue
		}
		if !strings.EqualFold(text[i:i+len(marker)], marker) {
			continue
		}
		if i > 0 && isBase32(text[i-1]) {
			continue // part of a longer word
		}
		end := i + len(TextPrefix)
		for end < len(text) && (text[end] == '-' || isBase32(text[end])) {
			end++
		}
		if end-i >= minEmbedded {
			return text[i:end]
		}
	}
	return ""
}

func isBase32(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '2' && c <= '7'
}
