package share

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func sample() Share {
	s := Share{Epoch: 1, Threshold: 2, Total: 3, Index: 2}
	for i := range s.SetID {
		s.SetID[i] = byte(i)
	}
	for i := range s.Value {
		s.Value[i] = byte(0x20 + i)
	}
	return s
}

func TestBinaryRoundTrip(t *testing.T) {
	s := sample()
	b := s.Bytes()
	if len(b) != EncodedSize {
		t.Fatalf("encoding is %d bytes, want %d", len(b), EncodedSize)
	}
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if got != s {
		t.Fatalf("round trip changed the share: %+v", got)
	}
}

// Every single-bit flip anywhere in the encoding must be rejected.
func TestEveryBitFlipIsCaught(t *testing.T) {
	b := sample().Bytes()
	for i := 0; i < len(b)*8; i++ {
		damaged := bytes.Clone(b)
		damaged[i/8] ^= 1 << (i % 8)
		if _, err := Parse(damaged); err == nil {
			t.Errorf("flipping bit %d was not detected", i)
		}
	}
}

func TestTextRoundTrip(t *testing.T) {
	s := sample()
	text := s.Text()
	if !strings.HasPrefix(text, "SC1-") {
		t.Fatalf("text %q does not start with SC1-", text)
	}
	variants := []string{
		text,
		strings.ToLower(text),
		strings.ReplaceAll(text, "-", " "),
		strings.ReplaceAll(text, "-", ""),
		"  " + strings.ReplaceAll(text, "-", "\n") + "\n",
	}
	for _, v := range variants {
		got, err := ParseText(v)
		if err != nil {
			t.Errorf("ParseText(%q): %v", v, err)
			continue
		}
		if got != s {
			t.Errorf("ParseText(%q) gave a different share", v)
		}
	}
}

// A one-character typo anywhere in the payload must be rejected.
func TestTextTyposAreCaught(t *testing.T) {
	text := sample().Text()
	for i := len(TextPrefix); i < len(text); i++ {
		if text[i] == '-' {
			continue
		}
		for _, r := range "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" {
			if byte(r) == text[i] {
				continue
			}
			typo := text[:i] + string(r) + text[i+1:]
			got, err := ParseText(typo)
			if err == nil && got != sample() {
				t.Fatalf("typo at %d (%c) gave a different, valid share", i, r)
			}
			// err == nil with an identical share can only happen in the
			// last character, whose low bits are unused padding. Harmless.
		}
	}
}

func TestValidation(t *testing.T) {
	cases := map[string]func(*Share){
		"epoch 0":           func(s *Share) { s.Epoch = 0 },
		"threshold 1":       func(s *Share) { s.Threshold = 1 },
		"total below k":     func(s *Share) { s.Total = 1 },
		"index 0":           func(s *Share) { s.Index = 0 },
		"index above total": func(s *Share) { s.Index = 4 },
	}
	for name, mutate := range cases {
		s := sample()
		mutate(&s)
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate() = %v, want ErrInvalid", name, err)
		}
		// A correctly checksummed but invalid share must not parse either.
		if _, err := Parse(s.Bytes()); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Parse() = %v, want ErrInvalid", name, err)
		}
	}
}

func TestParseRejectsOtherFormats(t *testing.T) {
	b := sample().Bytes()
	wrongMagic := bytes.Clone(b)
	wrongMagic[0] = 'X'
	wrongVersion := bytes.Clone(b)
	wrongVersion[2] = 2
	for name, in := range map[string][]byte{
		"short":         b[:10],
		"long":          append(bytes.Clone(b), 0),
		"wrong magic":   wrongMagic,
		"wrong version": wrongVersion,
	} {
		if _, err := Parse(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := ParseText("SC2-AAAA"); err == nil {
		t.Error("wrong text prefix accepted")
	}
	if _, err := ParseText("SC1-!!!!"); err == nil {
		t.Error("non-base32 text accepted")
	}
}

func TestFileRoundTrip(t *testing.T) {
	s := sample()
	file := FormatFile(s)
	for _, want := range []string{"proof of concept", "Share:    2 of 3", "Any 2 shares", "Version:  1", s.SetLabel()} {
		if !strings.Contains(file, want) {
			t.Errorf("share file is missing %q", want)
		}
	}
	got, err := ParseFile(strings.ReplaceAll(file, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got != s {
		t.Fatal("file round trip changed the share")
	}
	if n := len(s.Text()); n < minEmbedded {
		t.Fatalf("share text is %d characters, below the %d findEmbedded needs", n, minEmbedded)
	}
	// The page has a "SC1-…" placeholder before the real share.
	page := `<html><body><main><textarea placeholder="SC1-…"></textarea> SC1-ABCDE </main>` +
		`<div id="share" hidden>` + s.Text() + `</div></body></html>`
	if got, err := ParseFile(page); err != nil || got != s {
		t.Errorf("share embedded in a page: %v", err)
	}
	if _, err := ParseFile("no share in here"); !errors.Is(err, ErrInvalid) {
		t.Errorf("file without a share: error = %v, want ErrInvalid", err)
	}
}

func TestSetLabel(t *testing.T) {
	if got := sample().SetLabel(); got != "0001-0203" {
		t.Errorf("SetLabel() = %q, want 0001-0203", got)
	}
}

func FuzzParseText(f *testing.F) {
	f.Add(sample().Text())
	f.Add("SC1-")
	f.Fuzz(func(t *testing.T, text string) {
		s, err := ParseText(text)
		if err != nil {
			return
		}
		// Anything that parses must re-encode to an equivalent share.
		again, err := ParseText(s.Text())
		if err != nil || again != s {
			t.Fatalf("parsed share does not round-trip: %v", err)
		}
	})
}
