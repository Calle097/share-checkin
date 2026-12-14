package main

import (
	"bytes"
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
	for i := 0; i < 3; i++ {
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
