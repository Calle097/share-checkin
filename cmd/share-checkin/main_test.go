package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"share-checkin/checkin"
	"share-checkin/ledger"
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
	mustCLI(t, "challenge", "-ledger", ledgerPath, "-holder", "2")

	// Pick a code that is certainly wrong.
	l, err := ledger.Load(ledgerPath)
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
	_, errOut, code = cli(t, "combine", "-ledger", filepath.Join(b, "ledger.json"),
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

func TestErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kit")
	mustCLI(t, "split", "-out", dir)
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
