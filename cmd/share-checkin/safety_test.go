package main

// Tests for the safety checks added after the independent review: refusing
// out-of-date and unencrypted ledgers, all-or-nothing reshares, and never
// overwriting or leaving behind files.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An old copy of the ledger (a restored backup, say) would undo a reshare:
// kits locked with it open with the revoked shares. It is refused.
func TestStaleLedgerRefused(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	src, _ := makeFiles(t)
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", filepath.Join(base, "a.sckit"), filepath.Join(src, "single.txt"))

	backup := filepath.Join(base, "ledger-backup.json")
	data, _ := os.ReadFile(ledgerPath)
	os.WriteFile(backup, data, 0o600)
	newDir := filepath.Join(base, "v2")
	mustCLI(t, "reshare", "-ledger", ledgerPath, "-out", newDir, shareFile(dir, 1), shareFile(dir, 2))

	attempts := map[string][]string{
		"lock":     {"lock", "-ledger", backup, "-out", filepath.Join(base, "new.sckit"), filepath.Join(src, "single.txt")},
		"reshare":  {"reshare", "-ledger", backup, "-out", filepath.Join(base, "v2b"), shareFile(dir, 1), shareFile(dir, 2)},
		"handover": {"handover", "-ledger", backup, "-shares", filepath.Join(dir, "shares"), "-out", filepath.Join(base, "b")},
	}
	for name, args := range attempts {
		if _, errOut, code := cli(t, args...); code == 0 || !strings.Contains(errOut, "out of date") {
			t.Errorf("%s with an old ledger: exit %d, %s", name, code, errOut)
		}
	}
	for _, p := range []string{"new.sckit", "v2b", "b"} {
		if _, err := os.Stat(filepath.Join(base, p)); err == nil {
			t.Errorf("%s was created from an old ledger", p)
		}
	}
	if out := mustCLI(t, "status", "-ledger", backup); !strings.Contains(out, "out of date") {
		t.Errorf("status of an old ledger gives no warning:\n%s", out)
	}
}

// A plain ledger could have been put in place of the encrypted one. With a
// key given it is refused; and lock never uses a plain ledger's lock key.
func TestPlainLedgerRefused(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	key := useKey(t, dir)
	l, err := loadLedger(filepath.Join(dir, "ledger.json"), key)
	if err != nil {
		t.Fatal(err)
	}
	l.SetKey(nil)
	plain := filepath.Join(base, "plain.json")
	if err := l.Save(plain); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := cli(t, "status", "-ledger", plain); code == 0 || !strings.Contains(errOut, "may have been replaced") {
		t.Errorf("a plain ledger with a key: exit %d, %s", code, errOut)
	}
	t.Setenv(keyEnv, "")
	src, _ := makeFiles(t)
	kitPath := filepath.Join(base, "k.sckit")
	if _, errOut, code := cli(t, "lock", "-ledger", plain, "-out", kitPath, filepath.Join(src, "single.txt")); code == 0 ||
		!strings.Contains(errOut, "encrypt-ledger") {
		t.Errorf("lock with a plain ledger: exit %d, %s", code, errOut)
	}
	if _, err := os.Stat(kitPath); err == nil {
		t.Error("lock with a plain ledger made a kit")
	}
}

// If a kit can't be put in place halfway through a reshare, everything is
// put back: every kit, the ledger, and no new shares left lying around.
func TestReshareRollsBack(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	src, _ := makeFiles(t)
	kits := []string{filepath.Join(base, "a.sckit"), filepath.Join(base, "b.sckit"), filepath.Join(base, "c.sckit")}
	for _, k := range kits {
		mustCLI(t, "lock", "-ledger", ledgerPath, "-out", k, filepath.Join(src, "single.txt"))
	}
	before := fileHashes(t, base)

	// Fail the nth rename whose source matches.
	failAt := func(n int, match string) {
		calls := 0
		renameFile = func(from, to string) error {
			if strings.Contains(from, match) {
				if calls++; calls == n {
					return errors.New("simulated failure")
				}
			}
			return os.Rename(from, to)
		}
	}
	t.Cleanup(func() { renameFile = os.Rename })
	cases := map[string]func(){
		"second kit can't be replaced": func() { failAt(2, ".rewrap-") },
		"third kit can't be moved":     func() { failAt(3, ".sckit") },
	}
	newDir := filepath.Join(base, "v2")
	for name, setup := range cases {
		setup()
		_, errOut, code := cli(t, "reshare", "-ledger", ledgerPath, "-out", newDir, shareFile(dir, 1), shareFile(dir, 2))
		renameFile = os.Rename
		if code == 0 || !strings.Contains(errOut, "nothing was changed") || !strings.Contains(errOut, "simulated failure") {
			t.Errorf("%s: exit %d, %s", name, code, errOut)
		}
		after := fileHashes(t, base)
		if len(after) != len(before) {
			t.Errorf("%s: files appeared or disappeared: %d before, %d after", name, len(before), len(after))
		}
		for p, h := range before {
			if after[p] != h {
				t.Errorf("%s: %s changed", name, p)
			}
		}
	}
	// Everything still works with the old shares, and a reshare now succeeds.
	mustCLI(t, "unlock", "-kit", kits[1], "-out", filepath.Join(t.TempDir(), "r"), shareFile(dir, 1), shareFile(dir, 3))
	mustCLI(t, "reshare", "-ledger", ledgerPath, "-out", newDir, shareFile(dir, 1), shareFile(dir, 2))
	for _, k := range kits {
		mustCLI(t, "unlock", "-kit", k, "-out", filepath.Join(t.TempDir(), "r"), shareFile(newDir, 2), shareFile(newDir, 3))
	}
}

// A read-only kit is re-wrapped like any other, and no pre-reshare copy of
// it (which the old shares open) is left behind.
func TestReadOnlyKitReshares(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	src, _ := makeFiles(t)
	kitPath := filepath.Join(base, "a.sckit")
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitPath, filepath.Join(src, "single.txt"))
	if err := os.Chmod(kitPath, 0o400); err != nil {
		t.Fatal(err)
	}
	newDir := filepath.Join(base, "v2")
	out := mustCLI(t, "reshare", "-ledger", ledgerPath, "-out", newDir, shareFile(dir, 1), shareFile(dir, 2))
	if strings.Contains(out, "WARNING") {
		t.Errorf("reshare warned:\n%s", out)
	}
	if m, _ := filepath.Glob(filepath.Join(base, "*.pre-reshare-*")); len(m) > 0 {
		t.Errorf("pre-reshare copies left behind: %v", m)
	}
	mustCLI(t, "unlock", "-kit", kitPath, "-out", filepath.Join(t.TempDir(), "r"), shareFile(newDir, 1), shareFile(newDir, 3))
}

// A kit written into a folder that is being locked leaves itself out.
func TestLockIntoInputFolder(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	src, files := makeFiles(t)
	kitPath := filepath.Join(src, "family", "inside.sckit")
	mustCLI(t, "lock", "-ledger", filepath.Join(dir, "ledger.json"), "-out", kitPath, filepath.Join(src, "family"))
	restored := filepath.Join(t.TempDir(), "r")
	mustCLI(t, "unlock", "-kit", kitPath, "-out", restored, shareFile(dir, 1), shareFile(dir, 2))
	got := fileHashes(t, restored)
	want := 0
	for name, data := range files {
		if !strings.HasPrefix(name, "family/") {
			continue
		}
		want++
		if h, ok := got[filepath.Join(restored, filepath.FromSlash(name))]; !ok || h != sha256.Sum256(data) {
			t.Errorf("%s missing or wrong after unlocking", name)
		}
	}
	if len(got) != want {
		t.Errorf("unlocked %d files, want %d: the kit or its partial file went into itself", len(got), want)
	}
}

// split leaves nothing behind when it can't write the key where asked, and
// never touches a file that is already there.
func TestSplitRefusesBadKeyOut(t *testing.T) {
	base := t.TempDir()
	existing := filepath.Join(base, "existing.txt")
	os.WriteFile(existing, []byte("mine"), 0o600)
	cases := map[string]string{
		"key file exists":    existing,
		"no folder for key":  filepath.Join(base, "nope", "key.txt"),
		"key folder is file": filepath.Join(existing, "key.txt"),
	}
	for name, keyOut := range cases {
		out := filepath.Join(base, "set-"+strings.ReplaceAll(name, " ", "-"))
		if _, _, code := cli(t, "split", "-out", out, "-key-out", keyOut); code == 0 {
			t.Errorf("%s: split succeeded", name)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: the set folder was left behind", name)
		}
	}
	if b, _ := os.ReadFile(existing); string(b) != "mine" {
		t.Error("an existing file was changed")
	}
}

// A mistyped code (not six digits) uses no attempt.
func TestMalformedCodeUsesNoAttempt(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	mustCLI(t, "challenge", "-ledger", ledgerPath, "-holder", "1")
	for _, code := range []string{"12345", "1234567", "12a456"} {
		if _, errOut, exit := cli(t, "verify", "-ledger", ledgerPath, "-holder", "1", "-code", code); exit == 0 ||
			!strings.Contains(errOut, "no attempt was used") {
			t.Errorf("code %q: exit %d, %s", code, exit, errOut)
		}
	}
	l, _ := loadLedger(ledgerPath, "")
	if h, _ := l.Holder(1); h.Pending == nil || h.Pending.Attempts != 0 {
		t.Error("a mistyped code used an attempt")
	}
}

// page and calendar never overwrite a file.
func TestNoOverwrite(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	existing := filepath.Join(base, "existing")
	os.WriteFile(existing, []byte("mine"), 0o600)
	for _, args := range [][]string{
		{"calendar", "-ledger", filepath.Join(dir, "ledger.json"), "-out", existing},
		{"page", "-share", shareFile(dir, 1), "-out", existing},
	} {
		if _, errOut, code := cli(t, args...); code == 0 || !strings.Contains(errOut, "already exists") {
			t.Errorf("%s over an existing file: exit %d, %s", args[0], code, errOut)
		}
	}
	if b, _ := os.ReadFile(existing); !bytes.Equal(b, []byte("mine")) {
		t.Error("an existing file was overwritten")
	}
}
