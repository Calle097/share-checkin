package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"share-checkin/checkin"
	"share-checkin/kit"
	"share-checkin/ledger"
	"share-checkin/share"
)

// cli runs the command line in-process and returns stdout, stderr and the
// exit code.
func cli(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func mustCLI(t *testing.T, args ...string) string {
	t.Helper()
	out, errOut, code := cli(t, args...)
	if code != 0 {
		t.Fatalf("share-checkin %s: exit %d\n%s", strings.Join(args, " "), code, errOut)
	}
	return out
}

// useKey makes commands find the ledger key of the set in dir, the way a
// user would by setting SHARE_CHECKIN_KEY.
func useKey(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "ledger-key.txt")
	t.Setenv(keyEnv, p)
	return p
}

func setClock(t *testing.T, at time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}

var challengeRE = regexp.MustCompile(`\d{3}-\d{3}-\d{4}`)
var codeRE = regexp.MustCompile(`Check-in code: (\d{3} \d{3})`)

// The whole flow, as an owner and two holders would run it.
func TestEndToEnd(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "kit")
	out := mustCLI(t, "split", "-k", "2", "-n", "3", "-out", dir)
	if !strings.Contains(out, "PROOF OF CONCEPT") || !strings.Contains(out, "any 2 rebuild the key") {
		t.Fatalf("unexpected split output:\n%s", out)
	}
	ledgerPath := filepath.Join(dir, "ledger.json")
	useKey(t, dir)
	sharePath := func(i int) string { return filepath.Join(dir, "shares", "share-"+string(rune('0'+i))+".txt") }

	out = mustCLI(t, "status", "-ledger", ledgerPath)
	if !strings.Contains(out, "never checked") || !strings.Contains(out, "AT RISK") {
		t.Fatalf("fresh status should be at risk:\n%s", out)
	}

	// Holders 1 and 3 check in.
	for _, holder := range []int{1, 3} {
		h := string(rune('0' + holder))
		out = mustCLI(t, "challenge", "-ledger", ledgerPath, "-holder", h)
		challenge := challengeRE.FindString(out)
		if challenge == "" {
			t.Fatalf("no challenge in output:\n%s", out)
		}
		out = mustCLI(t, "answer", "-share", sharePath(holder), "-challenge", challenge)
		m := codeRE.FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("no code in answer output:\n%s", out)
		}
		out = mustCLI(t, "verify", "-ledger", ledgerPath, "-holder", h, "-code", m[1])
		if !strings.Contains(out, "Passed") {
			t.Fatalf("holder %d did not pass:\n%s", holder, out)
		}
	}
	out = mustCLI(t, "status", "-ledger", ledgerPath)
	if !strings.Contains(out, "2 of 3 holders passed") || !strings.Contains(out, "OK.") {
		t.Fatalf("status after two check-ins:\n%s", out)
	}

	// Any two shares rebuild the key, and it matches the ledger.
	out = mustCLI(t, "combine", "-ledger", ledgerPath, sharePath(1), sharePath(3))
	if !strings.Contains(out, "matches the ledger") {
		t.Fatalf("combine output:\n%s", out)
	}

	// Calendar export.
	ics := filepath.Join(dir, "checkins.ics")
	mustCLI(t, "calendar", "-ledger", ledgerPath, "-out", ics)
	data, err := os.ReadFile(ics)
	if err != nil || strings.Count(string(data), "BEGIN:VEVENT") != 3 {
		t.Fatalf("calendar file: %v\n%s", err, data)
	}
}

func TestWrongCodesAreCountedAcrossRuns(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "kit")
	mustCLI(t, "split", "-out", dir, "-labels", "Holder A,Holder B,Holder C")
	ledgerPath := filepath.Join(dir, "ledger.json")
	useKey(t, dir)
	mustCLI(t, "challenge", "-ledger", ledgerPath, "-holder", "2")

	// Pick a code that is certainly wrong.
	l, err := loadLedger(ledgerPath, "")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := l.Holder(2)
	s, err := readShare(filepath.Join(dir, "shares", "share-2.txt"))
	if err != nil {
		t.Fatal(err)
	}
	right, err := checkin.Answer(s, h.Pending.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if wrong == right {
		wrong = "000001"
	}

	// Each verify is a separate run, so the attempt count must be saved.
	var last string
	for range 3 {
		last = mustCLI(t, "verify", "-ledger", ledgerPath, "-holder", "2", "-code", wrong)
	}
	if !strings.Contains(last, "Failed: Holder B") {
		t.Fatalf("third wrong code should fail the check-in:\n%s", last)
	}
	out := mustCLI(t, "status", "-ledger", ledgerPath)
	if !strings.Contains(out, "failed") {
		t.Fatalf("status should show the failure:\n%s", out)
	}
}

func TestCombineDetectsMismatch(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	a, b := filepath.Join(base, "a"), filepath.Join(base, "b")
	mustCLI(t, "split", "-out", a)
	mustCLI(t, "split", "-out", b)
	_, errOut, code := cli(t, "combine", filepath.Join(a, "shares", "share-1.txt"), filepath.Join(b, "shares", "share-2.txt"))
	if code == 0 || !strings.Contains(errOut, "different set") {
		t.Fatalf("mixing sets should fail: exit %d, %s", code, errOut)
	}
	_, errOut, code = cli(t, "combine", "-ledger", filepath.Join(b, "ledger.json"), "-key", filepath.Join(b, "ledger-key.txt"),
		filepath.Join(a, "shares", "share-1.txt"), filepath.Join(a, "shares", "share-2.txt"))
	if code == 0 || !strings.Contains(errOut, "set") {
		t.Fatalf("shares from another set should not match the ledger: exit %d, %s", code, errOut)
	}
}

// split writes a page per holder when the engine is built, and the page
// command rebuilds one from a share file.
func TestHolderPages(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "kit")
	out := mustCLI(t, "split", "-out", dir)
	if strings.Contains(out, "no check-in engine") {
		t.Skip("engine not built; run: go generate ./page")
	}
	for i := 1; i <= 3; i++ {
		p := filepath.Join(dir, "shares", "share-"+string(rune('0'+i))+".html")
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("holder page %d: %v", i, err)
		}
		if !strings.Contains(string(data), "share "+string(rune('0'+i))+" of 3") {
			t.Errorf("page %d is for the wrong share", i)
		}
	}
	rebuilt := filepath.Join(dir, "again.html")
	mustCLI(t, "page", "-share", filepath.Join(dir, "shares", "share-2.txt"), "-out", rebuilt)
	a, _ := os.ReadFile(filepath.Join(dir, "shares", "share-2.html"))
	b, _ := os.ReadFile(rebuilt)
	if !bytes.Equal(a, b) {
		t.Error("the page command made a different page from the same share")
	}
}

// makeFiles generates test files from scratch.
func makeFiles(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	root := t.TempDir()
	random := make([]byte, 300_000)
	rand.Read(random)
	files := map[string][]byte{
		"family/letter.txt":     []byte("If you are reading this, the scans are in the scans folder.\n"),
		"family/scans/scan.bin": random,
		"single.txt":            []byte("a file locked on its own"),
	}
	for name, data := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, files
}

func fileHashes(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := os.ReadFile(p)
			out[p] = sha256.Sum256(data)
		}
		return err
	})
	return out
}

func TestLockAndUnlock(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "kit")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	sharesDir := filepath.Join(dir, "shares")

	src, files := makeFiles(t)
	before := fileHashes(t, src)
	kitPath := filepath.Join(t.TempDir(), "family.sckit")
	out := mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitPath,
		filepath.Join(src, "family"), filepath.Join(src, "single.txt"))
	if !strings.Contains(out, "Locked 3 files") || !strings.Contains(out, "original files were not changed") {
		t.Fatalf("lock output:\n%s", out)
	}
	after := fileHashes(t, src)
	if len(after) != len(before) {
		t.Fatal("files appeared or disappeared in the source folder")
	}
	for p, h := range before {
		if after[p] != h {
			t.Errorf("%s changed during locking", p)
		}
	}

	// Unlock with share 1's text file and share 3's page (or text file if
	// the pages were not built).
	share3 := filepath.Join(sharesDir, "share-3.html")
	if _, err := os.Stat(share3); err != nil {
		share3 = filepath.Join(sharesDir, "share-3.txt")
	}
	restored := filepath.Join(t.TempDir(), "restored")
	out = mustCLI(t, "unlock", "-kit", kitPath, "-out", restored, "-ledger", ledgerPath,
		filepath.Join(sharesDir, "share-1.txt"), share3)
	if !strings.Contains(out, "Unlocked 3 files") {
		t.Fatalf("unlock output:\n%s", out)
	}
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(restored, filepath.FromSlash(name)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(got, data) {
			t.Errorf("%s: contents differ after unlocking", name)
		}
	}

	// Failures.
	other := filepath.Join(t.TempDir(), "other")
	mustCLI(t, "split", "-out", other)
	share := func(d string, i int) string {
		return filepath.Join(d, "shares", "share-"+string(rune('0'+i))+".txt")
	}
	fresh := func() string { return filepath.Join(t.TempDir(), "out") }
	failures := map[string][]string{
		"kit exists":         {"lock", "-ledger", ledgerPath, "-out", kitPath, src},
		"nothing to lock":    {"lock", "-ledger", ledgerPath, "-out", filepath.Join(t.TempDir(), "k.sckit")},
		"one share":          {"unlock", "-kit", kitPath, "-out", fresh(), share(dir, 1)},
		"same share twice":   {"unlock", "-kit", kitPath, "-out", fresh(), share(dir, 1), share(dir, 1)},
		"other set's shares": {"unlock", "-kit", kitPath, "-out", fresh(), share(other, 1), share(other, 2)},
		"output exists":      {"unlock", "-kit", kitPath, "-out", restored, share(dir, 1), share(dir, 2)},
		"not a kit":          {"unlock", "-kit", ledgerPath, "-out", fresh(), share(dir, 1), share(dir, 2)},
	}
	for name, args := range failures {
		if _, errOut, code := cli(t, args...); code == 0 {
			t.Errorf("%s: succeeded, want an error", name)
		} else if errOut == "" {
			t.Errorf("%s: no error message", name)
		}
	}
}

func shareFile(dir string, i int) string {
	return filepath.Join(dir, "shares", "share-"+strconv.Itoa(i)+".txt")
}

// checkIn runs a check-in for a holder, answering with the given share file,
// and reports whether it passed.
func checkIn(t *testing.T, ledgerPath string, holder int, sharePath string) bool {
	t.Helper()
	h := strconv.Itoa(holder)
	challenge := challengeRE.FindString(mustCLI(t, "challenge", "-ledger", ledgerPath, "-holder", h))
	m := codeRE.FindStringSubmatch(mustCLI(t, "answer", "-share", sharePath, "-challenge", challenge))
	return strings.Contains(mustCLI(t, "verify", "-ledger", ledgerPath, "-holder", h, "-code", m[1]), "Passed")
}

func TestReshare(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir, "-labels", "Holder A,Holder B,Holder C")
	ledgerPath := filepath.Join(dir, "ledger.json")
	useKey(t, dir)

	src, files := makeFiles(t)
	kitA := filepath.Join(base, "a.sckit")
	kitB := filepath.Join(base, "b.sckit")
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitA, filepath.Join(src, "family"), filepath.Join(src, "single.txt"))
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitB, filepath.Join(src, "single.txt"))
	// A copy made before the reshare, which the ledger doesn't know about,
	// and one that is passed with -kit.
	oldCopy := filepath.Join(base, "old-copy.sckit")
	extra := filepath.Join(base, "extra.sckit")
	data, _ := os.ReadFile(kitA)
	os.WriteFile(oldCopy, data, 0o600)
	os.WriteFile(extra, data, 0o600)
	bData, _ := os.ReadFile(kitB)
	os.Remove(kitB) // a recorded kit that has gone missing

	newDir := filepath.Join(base, "epoch2")
	out := mustCLI(t, "reshare", "-ledger", ledgerPath, "-out", newDir,
		"-remove", "2", "-add", "Holder D", "-reason", "lost USB stick", "-kit", extra,
		shareFile(dir, 1), shareFile(dir, 3))
	for _, want := range []string{"from epoch 1 to epoch 2", "Any 2 of 3", "share-1  Holder A",
		"share-2  Holder C", "share-3  Holder D", "re-wrapped for the new shares: 2", "NOT re-wrapped: " + kitB + " (not found)"} {
		if !strings.Contains(out, want) {
			t.Errorf("reshare output lacks %q:\n%s", want, out)
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(base, "*.pre-reshare-*")); len(matches) > 0 {
		t.Errorf("pre-reshare copies left behind: %v", matches)
	}
	os.WriteFile(kitB, bData, 0o600) // it turns up again, still on epoch 1

	unlockWith := func(kitPath string, shares ...string) error {
		args := append([]string{"unlock", "-kit", kitPath, "-out", filepath.Join(t.TempDir(), "out")}, shares...)
		_, errOut, code := cli(t, args...)
		if code != 0 {
			return errors.New(errOut)
		}
		return nil
	}
	// New shares open the re-wrapped kits, with the right contents.
	restored := filepath.Join(t.TempDir(), "restored")
	mustCLI(t, "unlock", "-kit", kitA, "-out", restored, shareFile(newDir, 1), shareFile(newDir, 3))
	for name, want := range files {
		if got, _ := os.ReadFile(filepath.Join(restored, filepath.FromSlash(name))); !bytes.Equal(got, want) {
			t.Errorf("%s: wrong contents after the reshare", name)
		}
	}
	if err := unlockWith(extra, shareFile(newDir, 2), shareFile(newDir, 3)); err != nil {
		t.Errorf("the -kit kit was not re-wrapped: %v", err)
	}
	// Old shares no longer open them.
	if err := unlockWith(kitA, shareFile(dir, 1), shareFile(dir, 3)); err == nil {
		t.Error("old shares still open a re-wrapped kit")
	}
	// The documented limit: an untouched old copy still opens with old shares.
	if err := unlockWith(oldCopy, shareFile(dir, 1), shareFile(dir, 2)); err != nil {
		t.Errorf("old copy with old shares: %v", err)
	}

	// Check-ins: old pages fail, new ones pass.
	if checkIn(t, ledgerPath, 1, shareFile(dir, 1)) {
		t.Error("an old share passed a check-in")
	}
	if !checkIn(t, ledgerPath, 1, shareFile(newDir, 1)) {
		t.Error("the new share failed its check-in")
	}

	// New kits use the new lock key.
	kitC := filepath.Join(base, "c.sckit")
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitC, filepath.Join(src, "single.txt"))
	if err := unlockWith(kitC, shareFile(newDir, 2), shareFile(newDir, 3)); err != nil {
		t.Errorf("kit locked after the reshare: %v", err)
	}

	status := mustCLI(t, "status", "-ledger", ledgerPath)
	for _, want := range []string{"epoch 2", "Holder D", "Reshared 1 time(s)", "lost USB stick",
		kitB + "  still on version 1", kitA + "  current", extra + "  current", kitC} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
	if strings.Contains(status, "1, 2, 3, 1") {
		t.Errorf("status lists holders twice for a kit with two copies:\n%s", status)
	}

	// Old shares can't reshare again.
	if _, _, code := cli(t, "reshare", "-ledger", ledgerPath, "-out", filepath.Join(base, "x"),
		shareFile(dir, 1), shareFile(dir, 3)); code == 0 {
		t.Error("a reshare with old shares succeeded")
	}

	// A second reshare re-wraps the original and its copy again: the copy
	// named with -kit got its own record and didn't take over the original's.
	dir3 := filepath.Join(base, "epoch3")
	out = mustCLI(t, "reshare", "-ledger", ledgerPath, "-out", dir3, shareFile(newDir, 1), shareFile(newDir, 3))
	if !strings.Contains(out, "re-wrapped for the new shares: 3") {
		t.Errorf("second reshare:\n%s", out)
	}
	for _, k := range []string{kitA, extra, kitC} {
		if err := unlockWith(k, shareFile(dir3, 1), shareFile(dir3, 2)); err != nil {
			t.Errorf("%s after the second reshare: %v", filepath.Base(k), err)
		}
	}
}

func TestLedgerIsEncrypted(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	other := filepath.Join(base, "other")
	mustCLI(t, "split", "-out", dir, "-labels", "Very Private Label,Holder B,Holder C")
	mustCLI(t, "split", "-out", other)
	ledgerPath := filepath.Join(dir, "ledger.json")
	keyPath := filepath.Join(dir, "ledger-key.txt")

	raw, _ := os.ReadFile(ledgerPath)
	if strings.Contains(string(raw), "Very Private Label") || !strings.Contains(string(raw), "share-checkin-ledger-encrypted") {
		t.Fatalf("the ledger is not encrypted:\n%s", raw)
	}
	t.Setenv(keyEnv, "")
	if _, errOut, code := cli(t, "status", "-ledger", ledgerPath); code == 0 || !strings.Contains(errOut, "encrypted") {
		t.Errorf("status without the key: exit %d, %s", code, errOut)
	}
	if out := mustCLI(t, "status", "-ledger", ledgerPath, "-key", keyPath); !strings.Contains(out, "The ledger is encrypted.") {
		t.Errorf("status with -key:\n%s", out)
	}
	t.Setenv(keyEnv, keyPath)
	mustCLI(t, "status", "-ledger", ledgerPath)
	if _, errOut, code := cli(t, "status", "-ledger", ledgerPath, "-key", filepath.Join(other, "ledger-key.txt")); code == 0 ||
		!strings.Contains(errOut, "different ledger") {
		t.Errorf("status with another set's key: exit %d, %s", code, errOut)
	}
	// Saving keeps it encrypted.
	mustCLI(t, "challenge", "-ledger", ledgerPath, "-holder", "1")
	raw, _ = os.ReadFile(ledgerPath)
	if strings.Contains(string(raw), "Very Private Label") {
		t.Fatal("the ledger was saved unencrypted")
	}
}

func TestEncryptLedger(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	// Make a plain ledger, as earlier versions wrote.
	l, err := loadLedger(filepath.Join(dir, "ledger.json"), filepath.Join(dir, "ledger-key.txt"))
	if err != nil {
		t.Fatal(err)
	}
	l.SetKey(nil)
	plain := filepath.Join(base, "plain.json")
	if err := l.Save(plain); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keyEnv, "")
	if out := mustCLI(t, "status", "-ledger", plain); !strings.Contains(out, "not encrypted") {
		t.Errorf("status of a plain ledger:\n%s", out)
	}
	newKey := filepath.Join(base, "new-key.txt")
	mustCLI(t, "encrypt-ledger", "-ledger", plain, "-key-out", newKey)
	if _, err := ledger.Load(plain); !errors.Is(err, ledger.ErrNeedKey) {
		t.Fatalf("after encrypt-ledger, loading without a key: %v", err)
	}
	mustCLI(t, "status", "-ledger", plain, "-key", newKey)
	if _, errOut, code := cli(t, "encrypt-ledger", "-ledger", plain, "-key-out", filepath.Join(base, "k2.txt")); code == 0 ||
		!strings.Contains(errOut, "already encrypted") {
		t.Errorf("encrypting twice: exit %d, %s", code, errOut)
	}
	if _, _, code := cli(t, "encrypt-ledger", "-ledger", plain, "-key-out", newKey); code == 0 {
		t.Error("an existing key file was overwritten")
	}
}

// If the ledger or its key is lost, k shares rebuild a working ledger:
// the same check keys, lock key and fingerprint.
func TestRebuildLedger(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-k", "2", "-n", "4", "-out", dir)
	useKey(t, dir)
	src, files := makeFiles(t)
	kitA := filepath.Join(base, "a.sckit")
	mustCLI(t, "lock", "-ledger", filepath.Join(dir, "ledger.json"), "-out", kitA, filepath.Join(src, "family"))

	// The ledger and its key are gone; shares 1 and 3 remain.
	os.Remove(filepath.Join(dir, "ledger.json"))
	os.Remove(filepath.Join(dir, "ledger-key.txt"))
	rebuilt := filepath.Join(base, "rebuilt")
	out := mustCLI(t, "rebuild-ledger", "-out", rebuilt, "-labels", "Holder A,Holder B,Holder C,Holder D",
		"-kit", kitA, shareFile(dir, 1), shareFile(dir, 3))
	if !strings.Contains(out, "opened 1 kit(s)") {
		t.Errorf("rebuild output:\n%s", out)
	}
	newLedger := filepath.Join(rebuilt, "ledger.json")
	useKey(t, rebuilt)

	// Holders 2 and 4, whose shares were not used, pass check-ins.
	for _, h := range []int{2, 4} {
		if !checkIn(t, newLedger, h, shareFile(dir, h)) {
			t.Errorf("holder %d failed a check-in against the rebuilt ledger", h)
		}
	}
	// The fingerprint and lock key are the same: combine confirms, and a kit
	// locked with the rebuilt ledger opens with the original shares.
	mustCLI(t, "combine", "-ledger", newLedger, shareFile(dir, 2), shareFile(dir, 4))
	kitB := filepath.Join(base, "b.sckit")
	mustCLI(t, "lock", "-ledger", newLedger, "-out", kitB, filepath.Join(src, "single.txt"))
	restored := filepath.Join(t.TempDir(), "r")
	mustCLI(t, "unlock", "-kit", kitB, "-out", restored, shareFile(dir, 2), shareFile(dir, 4))
	if got, _ := os.ReadFile(filepath.Join(restored, "single.txt")); !bytes.Equal(got, files["single.txt"]) {
		t.Error("kit locked with the rebuilt ledger has wrong contents")
	}
	// The verified kit was recorded, so a reshare re-wraps it.
	status := mustCLI(t, "status", "-ledger", newLedger)
	if !strings.Contains(status, kitA) {
		t.Errorf("status lacks the recorded kit:\n%s", status)
	}

	// Wrong shares are caught when a kit or an extra share can tell.
	other := filepath.Join(base, "other")
	mustCLI(t, "split", "-k", "2", "-n", "4", "-out", other)
	mixed := filepath.Join(base, "mixed")
	if _, _, code := cli(t, "rebuild-ledger", "-out", mixed, "-kit", kitA, shareFile(other, 1), shareFile(other, 2)); code == 0 {
		t.Error("another set's shares were accepted for this set's kit")
	}
	// A damaged share 3 (still with a valid checksum) next to good shares
	// 1 and 2: three shares that don't fit one polynomial are refused.
	bad, _ := readShare(shareFile(dir, 3))
	bad.Value[0] ^= 1
	badPath := filepath.Join(base, "bad-share.txt")
	os.WriteFile(badPath, []byte(share.FormatFile(bad)), 0o600)
	if _, errOut, code := cli(t, "rebuild-ledger", "-out", mixed, shareFile(dir, 1), shareFile(dir, 2), badPath); code == 0 ||
		!strings.Contains(errOut, "don't fit together") {
		t.Errorf("an inconsistent share was accepted: %s", errOut)
	}
	if _, err := os.Stat(mixed); err == nil {
		t.Error("a failed rebuild left a folder behind")
	}
}

func TestHandover(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir, "-labels", "Holder A,Holder B,Holder C")
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	sharesDir := filepath.Join(dir, "shares")
	src, files := makeFiles(t)
	kitDir := filepath.Join(base, "kits")
	os.MkdirAll(kitDir, 0o700)
	kitA := filepath.Join(kitDir, "family.sckit")
	kitB := filepath.Join(base, "family.sckit") // same name, different folder
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitA, filepath.Join(src, "family"), filepath.Join(src, "single.txt"))
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitB, filepath.Join(src, "single.txt"))

	if s := mustCLI(t, "status", "-ledger", ledgerPath); !strings.Contains(s, "not yet in the handover bundles of holder(s) 1, 2, 3") {
		t.Errorf("status before any handover:\n%s", s)
	}

	bundles := filepath.Join(base, "bundles")
	out := mustCLI(t, "handover", "-ledger", ledgerPath, "-shares", sharesDir, "-out", bundles)
	if !strings.Contains(out, "Prepared 3 handover bundle(s)") || !strings.Contains(out, "2 kit(s)") {
		t.Fatalf("handover output:\n%s", out)
	}
	_, pagesBuilt := os.Stat(filepath.Join(sharesDir, "share-1.html"))
	for i, label := range []string{"Holder-A", "Holder-B", "Holder-C"} {
		n := strconv.Itoa(i + 1)
		folder := filepath.Join(bundles, "holder-"+n+"-"+label)
		same := func(a, b string) {
			x, err1 := os.ReadFile(a)
			y, err2 := os.ReadFile(b)
			if err1 != nil || err2 != nil || !bytes.Equal(x, y) {
				t.Errorf("%s differs from %s (%v, %v)", b, a, err1, err2)
			}
		}
		same(shareFile(dir, i+1), filepath.Join(folder, "share-"+n+".txt"))
		if pagesBuilt == nil {
			same(filepath.Join(sharesDir, "share-"+n+".html"), filepath.Join(folder, "share-"+n+".html"))
		}
		same(kitA, filepath.Join(folder, "kits", "family.sckit"))
		same(kitB, filepath.Join(folder, "kits", "family-2.sckit"))
		note, _ := os.ReadFile(filepath.Join(folder, "READ-ME-FIRST.txt"))
		for _, want := range []string{"You are holder " + n + " of 3", "Any 2 of the 3 holders", "family-2.sckit", "Recover the locked files"} {
			if !strings.Contains(string(note), want) {
				t.Errorf("holder %s's note lacks %q", n, want)
			}
		}
	}
	// What is in two bundles is enough to recover.
	restored := filepath.Join(t.TempDir(), "r")
	mustCLI(t, "unlock", "-kit", filepath.Join(bundles, "holder-1-Holder-A", "kits", "family.sckit"), "-out", restored,
		filepath.Join(bundles, "holder-1-Holder-A", "share-1.txt"), filepath.Join(bundles, "holder-3-Holder-C", "share-3.txt"))
	for name, want := range files {
		if got, _ := os.ReadFile(filepath.Join(restored, filepath.FromSlash(name))); !bytes.Equal(got, want) {
			t.Errorf("%s: wrong contents when recovering from the bundles", name)
		}
	}
	if s := mustCLI(t, "status", "-ledger", ledgerPath); strings.Contains(s, "not yet in the handover bundles") {
		t.Errorf("status after the handover still reports missing kits:\n%s", s)
	}

	// A new kit is missing from every bundle until holders get new ones.
	kitC := filepath.Join(base, "c.sckit")
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitC, filepath.Join(src, "single.txt"))
	mustCLI(t, "handover", "-ledger", ledgerPath, "-shares", sharesDir, "-out", filepath.Join(base, "b2"), "-holders", "2")
	if s := mustCLI(t, "status", "-ledger", ledgerPath); !strings.Contains(s, "c.sckit  current; not yet in the handover bundles of holder(s) 1, 3") {
		t.Errorf("status after re-bundling holder 2:\n%s", s)
	}

	// A kit that has gone missing is reported, not silently dropped.
	os.Remove(kitB)
	if out := mustCLI(t, "handover", "-ledger", ledgerPath, "-shares", sharesDir, "-out", filepath.Join(base, "b3")); !strings.Contains(out, "NOT included: "+kitB+" (not found)") {
		t.Errorf("missing kit not reported:\n%s", out)
	}
	// A holder named twice gets one bundle.
	if out := mustCLI(t, "handover", "-ledger", ledgerPath, "-shares", sharesDir, "-out", filepath.Join(base, "b5"), "-holders", "2,2"); !strings.Contains(out, "Prepared 1 handover bundle(s)") {
		t.Errorf("-holders 2,2:\n%s", out)
	}

	// Failures: existing folder, unknown holder, another set's shares, and
	// old shares after a reshare.
	other := filepath.Join(base, "other")
	mustCLI(t, "split", "-out", other)
	newDir := filepath.Join(base, "v2")
	mustCLI(t, "reshare", "-ledger", ledgerPath, "-out", newDir, shareFile(dir, 1), shareFile(dir, 2))
	failures := map[string][]string{
		"folder exists":      {"-shares", filepath.Join(newDir, "shares"), "-out", bundles},
		"unknown holder":     {"-shares", filepath.Join(newDir, "shares"), "-out", filepath.Join(base, "x1"), "-holders", "9"},
		"other set":          {"-shares", filepath.Join(other, "shares"), "-out", filepath.Join(base, "x2")},
		"old shares":         {"-shares", sharesDir, "-out", filepath.Join(base, "x3")},
		"no shares in there": {"-shares", base, "-out", filepath.Join(base, "x4")},
	}
	for name, args := range failures {
		args = append([]string{"handover", "-ledger", ledgerPath}, args...)
		if _, errOut, code := cli(t, args...); code == 0 {
			t.Errorf("%s: succeeded", name)
		} else if name == "old shares" && !strings.Contains(errOut, "not holder 1's current share") {
			t.Errorf("old shares: %s", errOut)
		}
	}
	for _, x := range []string{"x1", "x2", "x3", "x4"} {
		if _, err := os.Stat(filepath.Join(base, x)); err == nil {
			t.Errorf("a failed handover left %s behind", x)
		}
	}
	// A current share-1.txt next to an old share-1.html from before the
	// reshare: the old page must not end up in a bundle.
	if pagesBuilt == nil {
		mixed := filepath.Join(base, "mixed")
		os.MkdirAll(mixed, 0o700)
		for i := 1; i <= 3; i++ {
			n := strconv.Itoa(i)
			txt, _ := os.ReadFile(filepath.Join(newDir, "shares", "share-"+n+".txt"))
			os.WriteFile(filepath.Join(mixed, "share-"+n+".txt"), txt, 0o600)
		}
		oldPage, _ := os.ReadFile(filepath.Join(sharesDir, "share-1.html"))
		os.WriteFile(filepath.Join(mixed, "share-1.html"), oldPage, 0o600)
		if _, errOut, code := cli(t, "handover", "-ledger", ledgerPath, "-shares", mixed, "-out", filepath.Join(base, "x5")); code == 0 ||
			!strings.Contains(errOut, "share-1.html is not holder 1's current share") {
			t.Errorf("an old page next to a current share was accepted: %s", errOut)
		}
	}
	// The new version's shares work.
	mustCLI(t, "handover", "-ledger", ledgerPath, "-shares", filepath.Join(newDir, "shares"), "-out", filepath.Join(base, "b4"))
}

// Anyone with the ledger's public lock key can encrypt a kit for the set,
// but only the owner can sign one. A forgery must be refused everywhere.
func TestForgedKitRefused(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	l, err := loadLedger(ledgerPath, "")
	if err != nil {
		t.Fatal(err)
	}
	lockKey, _ := l.LockKeyBytes()
	setID, _ := l.SetIDBytes()
	impostor, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	var archive bytes.Buffer
	src, _ := makeFiles(t)
	kit.WriteArchive(&archive, []string{filepath.Join(src, "single.txt")})
	forged, err := kit.Seal(archive.Bytes(), lockKey, kit.Header{SetID: setID, Epoch: l.Epoch}, impostor)
	if err != nil {
		t.Fatal(err)
	}
	forgedPath := filepath.Join(base, "forged.sckit")
	os.WriteFile(forgedPath, forged, 0o600)

	attempts := map[string][]string{
		"unlock":       {"unlock", "-kit", forgedPath, "-out", filepath.Join(base, "out"), shareFile(dir, 1), shareFile(dir, 2)},
		"reshare -kit": {"reshare", "-ledger", ledgerPath, "-out", filepath.Join(base, "v2"), "-kit", forgedPath, shareFile(dir, 1), shareFile(dir, 2)},
		"rebuild -kit": {"rebuild-ledger", "-out", filepath.Join(base, "rebuilt"), "-kit", forgedPath, shareFile(dir, 1), shareFile(dir, 2)},
	}
	for name, args := range attempts {
		if _, errOut, code := cli(t, args...); code == 0 || !strings.Contains(errOut, "not made by the owner") {
			t.Errorf("%s: exit %d, %s", name, code, errOut)
		}
	}
	for _, p := range []string{"out", "v2", "rebuilt"} {
		if _, err := os.Stat(filepath.Join(base, p)); err == nil {
			t.Errorf("a refused forgery left %s behind", p)
		}
	}
	// A genuine kit from the same ledger opens.
	genuine := filepath.Join(base, "genuine.sckit")
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", genuine, filepath.Join(src, "single.txt"))
	mustCLI(t, "unlock", "-kit", genuine, "-out", filepath.Join(base, "ok"), shareFile(dir, 1), shareFile(dir, 2))
}

// A reshare that fails must leave everything exactly as it was.
func TestReshareChangesNothingOnFailure(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	base := t.TempDir()
	dir := filepath.Join(base, "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	other := filepath.Join(base, "other")
	mustCLI(t, "split", "-out", other)
	ledgerPath := filepath.Join(dir, "ledger.json")
	src, _ := makeFiles(t)
	kitA := filepath.Join(base, "a.sckit")
	kitB := filepath.Join(base, "b.sckit")
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitA, filepath.Join(src, "single.txt"))
	mustCLI(t, "lock", "-ledger", ledgerPath, "-out", kitB, filepath.Join(src, "family"))

	// Damage kit B's last chunk.
	b, _ := os.ReadFile(kitB)
	b[len(b)-10] ^= 1
	os.WriteFile(kitB, b, 0o600)

	snapshot := func() map[string][32]byte { return fileHashes(t, base) }
	before := snapshot()
	newDir := filepath.Join(base, "epoch2")
	cases := map[string][]string{
		"damaged kit":     {shareFile(dir, 1), shareFile(dir, 2)},
		"other set":       {shareFile(other, 1), shareFile(other, 2)},
		"too few shares":  {shareFile(dir, 1)},
		"k too large":     {"-k", "4", shareFile(dir, 1), shareFile(dir, 2)},
		"unknown holder":  {"-remove", "7", shareFile(dir, 1), shareFile(dir, 2)},
		"too few holders": {"-remove", "1,2", shareFile(dir, 1), shareFile(dir, 2)},
	}
	for name, extra := range cases {
		args := append([]string{"reshare", "-ledger", ledgerPath, "-out", newDir}, extra...)
		if _, errOut, code := cli(t, args...); code == 0 {
			t.Errorf("%s: reshare succeeded", name)
		} else if name == "damaged kit" && !strings.Contains(errOut, "nothing was changed") {
			t.Errorf("%s: error does not say nothing changed: %s", name, errOut)
		}
		after := snapshot()
		if len(after) != len(before) {
			t.Fatalf("%s: files appeared or disappeared", name)
		}
		for p, h := range before {
			if after[p] != h {
				t.Errorf("%s: %s changed", name, p)
			}
		}
		if _, err := os.Stat(newDir); err == nil {
			t.Fatalf("%s: the new shares folder was left behind", name)
		}
	}
}

func TestErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kit")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	cases := [][]string{
		{},
		{"nonsense"},
		{"split"},                               // no -out
		{"split", "-out", dir},                  // folder exists
		{"split", "-k", "1", "-out", dir + "x"}, // threshold too low
		{"split", "-n", "2", "-labels", "only one", "-out", dir + "y"},
		{"challenge", "-ledger", filepath.Join(dir, "ledger.json")}, // no -holder
		{"challenge", "-ledger", filepath.Join(dir, "ledger.json"), "-holder", "7"},
		{"verify", "-ledger", filepath.Join(dir, "ledger.json"), "-holder", "1", "-code", "123456"},     // no challenge
		{"answer", "-share", filepath.Join(dir, "shares", "share-1.txt"), "-challenge", "123-456-7890"}, // typo
		{"combine", filepath.Join(dir, "shares", "share-1.txt")},
	}
	for _, args := range cases {
		if _, _, code := cli(t, args...); code == 0 {
			t.Errorf("share-checkin %v: exit 0, want an error", args)
		}
	}
	if out, _, code := cli(t, "help"); code != 0 || !strings.Contains(out, "PROOF OF CONCEPT") {
		t.Errorf("help: exit %d\n%s", code, out)
	}
}
