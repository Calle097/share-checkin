package ledger

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"share-checkin/checkin"
)

func TestKeyText(t *testing.T) {
	k := NewKey()
	text := k.Text()
	if !strings.HasPrefix(text, "SLK1-") {
		t.Fatalf("key text %q", text)
	}
	for _, v := range []string{text, strings.ToLower(text), strings.ReplaceAll(text, "-", " ")} {
		got, err := ParseKeyText(v)
		if err != nil || got != k {
			t.Errorf("ParseKeyText(%q) = %v", v, err)
		}
	}
	// A one-character typo anywhere is caught (or, in the last character's
	// unused bits, harmless).
	for i := len(KeyTextPrefix); i < len(text); i++ {
		if text[i] == '-' {
			continue
		}
		for _, r := range "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" {
			if byte(r) == text[i] {
				continue
			}
			got, err := ParseKeyText(text[:i] + string(r) + text[i+1:])
			if err == nil && got != k {
				t.Fatalf("typo at %d gave a different valid key", i)
			}
		}
	}
	for _, bad := range []string{"", "SLK1-", "SC1-ABCDE", k.Text()[:30]} {
		if _, err := ParseKeyText(bad); !errors.Is(err, ErrBadKeyFile) {
			t.Errorf("ParseKeyText(%q) error = %v", bad, err)
		}
	}
}

func TestKeyFile(t *testing.T) {
	k := NewKey()
	path := filepath.Join(t.TempDir(), "ledger-key.txt")
	os.WriteFile(path, []byte(strings.ReplaceAll(FormatKeyFile(k, "1234-ABCD"), "\n", "\r\n")), 0o600)
	got, err := ReadKeyFile(path)
	if err != nil || got != k {
		t.Fatalf("ReadKeyFile: %v", err)
	}
	os.WriteFile(path, []byte("nothing here"), 0o600)
	if _, err := ReadKeyFile(path); !errors.Is(err, ErrBadKeyFile) {
		t.Errorf("error = %v, want ErrBadKeyFile", err)
	}
}

func TestEncryptedLedger(t *testing.T) {
	l, shares, _ := fixture(t)
	l.Holders[1].Label = "Very Private Label"
	k := NewKey()
	l.SetKey(&k)
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.json")
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, secret := range []string{"Very Private Label", l.Holders[0].CheckKey, l.LockKey} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the encrypted file contains %q in the clear", secret[:min(20, len(secret))])
		}
	}
	if !strings.Contains(string(raw), encryptedFormat) || !strings.Contains(string(raw), l.SetLabel()) {
		t.Error("the envelope lacks its format or set label")
	}

	// Round trip, and the loaded ledger stays encrypted when saved again.
	got, err := LoadWithKey(path, &k)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Encrypted() || got.Holders[1].Label != "Very Private Label" {
		t.Fatalf("loaded ledger: encrypted %v, label %q", got.Encrypted(), got.Holders[1].Label)
	}
	c, _ := got.IssueChallenge(1, t0)
	if err := got.Save(path); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(path)
	if strings.Contains(string(again), c) {
		t.Error("the challenge is visible after saving again")
	}
	if res, err := mustLoad(t, path, &k).Verify(1, answer(t, shares[0], c), t0); err != nil || res.Outcome != Verified {
		t.Fatalf("check-in after reload: %+v, %v", res, err)
	}

	// Failures.
	if _, err := Load(path); !errors.Is(err, ErrNeedKey) {
		t.Errorf("no key: error = %v, want ErrNeedKey", err)
	}
	other := NewKey()
	if _, err := LoadWithKey(path, &other); !errors.Is(err, ErrWrongKey) {
		t.Errorf("other key: error = %v, want ErrWrongKey", err)
	}
	var env map[string]any
	json.Unmarshal(again, &env)
	for field, value := range map[string]any{"set": "0000-0000", "ciphertext": "AAAA" + env["ciphertext"].(string)[4:]} {
		tampered := maps.Clone(env)
		tampered[field] = value
		data, _ := json.Marshal(tampered)
		p := filepath.Join(dir, field+".json")
		os.WriteFile(p, data, 0o600)
		if _, err := LoadWithKey(p, &k); !errors.Is(err, ErrDamaged) {
			t.Errorf("changed %s: error = %v, want ErrDamaged", field, err)
		}
	}
}

func mustLoad(t *testing.T, path string, k *Key) *Ledger {
	t.Helper()
	l, err := LoadWithKey(path, k)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPlainLedgerStillLoads(t *testing.T) {
	l, _, _ := fixture(t)
	path := filepath.Join(t.TempDir(), "ledger.json")
	l.Save(path)
	got, err := Load(path) // no key: an old plain ledger still opens
	if err != nil {
		t.Fatal(err)
	}
	if got.Encrypted() {
		t.Error("a plain ledger was reported as encrypted")
	}
	// With a key, a plain file is suspicious: it may have replaced the real,
	// encrypted ledger.
	k := NewKey()
	if _, err := LoadWithKey(path, &k); !errors.Is(err, ErrPlainWithKey) {
		t.Errorf("plain ledger loaded with a key: error = %v, want ErrPlainWithKey", err)
	}
}

func TestAdvanceKeepsEncryption(t *testing.T) {
	l, _, _ := fixture(t)
	k := NewKey()
	l.SetKey(&k)
	keys := make([]checkin.Key, 3)
	if err := l.Advance(2, keys, nil, make([]byte, 8), []byte{1}, make([]byte, 32), "", nil, t0); err != nil {
		t.Fatal(err)
	}
	if !l.Encrypted() {
		t.Fatal("a reshare dropped the ledger's encryption")
	}
}
