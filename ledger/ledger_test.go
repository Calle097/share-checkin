package ledger

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"share-checkin/checkin"
	"share-checkin/kit"
	"share-checkin/shamir"
	"share-checkin/share"
)

var t0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

// fixture splits a fresh random secret 2-of-3 and returns the ledger, the
// shares (as their holders would have them) and the secret.
func fixture(t *testing.T) (*Ledger, []share.Share, []byte) {
	t.Helper()
	secret := make([]byte, 32)
	rand.Read(secret)
	var id [share.SetIDSize]byte
	rand.Read(id[:])
	parts, err := shamir.Split(secret, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	var shares []share.Share
	var keys []checkin.Key
	for _, p := range parts {
		s := share.Share{SetID: id, Epoch: 1, Threshold: 2, Total: 3, Index: p.X}
		copy(s.Value[:], p.Y)
		k, err := checkin.DeriveKey(s)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, s)
		keys = append(keys, k)
	}
	fp, err := checkin.SecretFingerprint(secret, id)
	if err != nil {
		t.Fatal(err)
	}
	lockKey, err := kit.LockKey(secret, id)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := kit.SigningSeed(secret, id)
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(id, 1, 2, keys, []string{"Holder 1", "", "Holder 3"}, fp, lockKey, seed, 365, t0)
	if err != nil {
		t.Fatal(err)
	}
	return l, shares, secret
}

func answer(t *testing.T, s share.Share, challenge string) string {
	t.Helper()
	code, err := checkin.Answer(s, challenge)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestCheckInPasses(t *testing.T) {
	l, shares, _ := fixture(t)
	c, err := l.IssueChallenge(2, t0)
	if err != nil {
		t.Fatal(err)
	}
	res, err := l.Verify(2, answer(t, shares[1], c), t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != Verified {
		t.Fatalf("outcome = %v, want Verified", res.Outcome)
	}
	h, _ := l.Holder(2)
	if h.LastVerified == nil || !h.LastVerified.Equal(t0.Add(time.Hour)) || h.Pending != nil {
		t.Fatalf("holder not updated: %+v", h)
	}
	if h.Label != "Holder 2" {
		t.Errorf("empty label became %q, want Holder 2", h.Label)
	}
}

// Another holder's share must not answer this holder's challenge.
func TestAnswerFromWrongShareFails(t *testing.T) {
	l, shares, _ := fixture(t)
	c, _ := l.IssueChallenge(1, t0)
	res, err := l.Verify(1, answer(t, shares[2], c), t0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != WrongCode || res.AttemptsLeft != 2 {
		t.Fatalf("result = %+v, want WrongCode with 2 attempts left", res)
	}
}

func TestThreeWrongCodesFail(t *testing.T) {
	l, shares, _ := fixture(t)
	c, _ := l.IssueChallenge(1, t0)
	right := answer(t, shares[0], c)
	wrong := "000000"
	if wrong == right {
		wrong = "000001"
	}
	for i, want := range []Outcome{WrongCode, WrongCode, Failed} {
		res, err := l.Verify(1, wrong, t0)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != want {
			t.Fatalf("attempt %d: outcome %v, want %v", i+1, res.Outcome, want)
		}
	}
	// The challenge is burned: even the right code is refused now.
	if _, err := l.Verify(1, right, t0); !errors.Is(err, ErrNoPending) {
		t.Fatalf("after failing, error = %v, want ErrNoPending", err)
	}
	if st := l.Status(t0).Holders[0].State; st != StateFailed {
		t.Fatalf("state = %q, want failed", st)
	}
	// Passing a new check-in clears the failure.
	c2, _ := l.IssueChallenge(1, t0.Add(day))
	if res, _ := l.Verify(1, answer(t, shares[0], c2), t0.Add(day)); res.Outcome != Verified {
		t.Fatal("new check-in did not pass")
	}
	if st := l.Status(t0.Add(day)).Holders[0].State; st != StateOK {
		t.Fatalf("state = %q after passing again, want ok", st)
	}
}

func TestNewChallengeReplacesOldOne(t *testing.T) {
	l, shares, _ := fixture(t)
	old, _ := l.IssueChallenge(1, t0)
	if _, err := l.IssueChallenge(1, t0); err != nil {
		t.Fatal(err)
	}
	res, err := l.Verify(1, answer(t, shares[0], old), t0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome == Verified {
		t.Fatal("the answer to a replaced challenge was accepted")
	}
}

func TestChallengesAreNeverReused(t *testing.T) {
	l, _, _ := fixture(t)
	defer func(f func() (string, error)) { newChallenge = f }(newChallenge)
	queue := []string{"1234567897", "1234567897", "1234567897", "9876543217"}
	newChallenge = func() (string, error) {
		c := queue[0]
		queue = queue[1:]
		return c, nil
	}
	first, _ := l.IssueChallenge(1, t0)
	second, _ := l.IssueChallenge(1, t0)
	if first != "1234567897" || second != "9876543217" {
		t.Fatalf("got %s then %s; the repeat should have been skipped", first, second)
	}
	// Reuse is tracked per holder, so another holder may get the same digits.
	queue = []string{"1234567897"}
	if c, _ := l.IssueChallenge(2, t0); c != "1234567897" {
		t.Fatalf("holder 2 got %s", c)
	}
}

func TestChallengeExpires(t *testing.T) {
	l, shares, _ := fixture(t)
	c, _ := l.IssueChallenge(1, t0)
	late := t0.Add(ChallengeLifetime + time.Minute)
	if _, err := l.Verify(1, answer(t, shares[0], c), late); !errors.Is(err, ErrExpired) {
		t.Fatalf("error = %v, want ErrExpired", err)
	}
	if h, _ := l.Holder(1); h.Pending != nil {
		t.Fatal("expired challenge still open")
	}
}

func TestVerifyErrors(t *testing.T) {
	l, _, _ := fixture(t)
	if _, err := l.Verify(1, "123456", t0); !errors.Is(err, ErrNoPending) {
		t.Errorf("no challenge: error = %v", err)
	}
	if _, err := l.Verify(9, "123456", t0); !errors.Is(err, ErrUnknownHolder) {
		t.Errorf("unknown holder: error = %v", err)
	}
	if _, err := l.IssueChallenge(0, t0); !errors.Is(err, ErrUnknownHolder) {
		t.Errorf("holder 0: error = %v", err)
	}
}

func TestStatus(t *testing.T) {
	l, shares, _ := fixture(t)
	r := l.Status(t0)
	if r.Current != 0 || r.Healthy() {
		t.Fatalf("fresh split: %d current, healthy %v", r.Current, r.Healthy())
	}
	for _, h := range r.Holders {
		if h.State != StateNever {
			t.Fatalf("fresh holder %d is %q", h.Index, h.State)
		}
	}

	pass := func(i int, at time.Time) {
		c, _ := l.IssueChallenge(i, at)
		if res, _ := l.Verify(i, answer(t, shares[i-1], c), at); res.Outcome != Verified {
			t.Fatalf("holder %d did not pass", i)
		}
	}
	pass(1, t0)
	pass(2, t0.Add(-340*day)) // due again in 25 days: inside the 30-day window

	r = l.Status(t0)
	want := map[int]State{1: StateOK, 2: StateDueSoon, 3: StateNever}
	for _, h := range r.Holders {
		if h.State != want[h.Index] {
			t.Errorf("holder %d: %q, want %q", h.Index, h.State, want[h.Index])
		}
	}
	if r.Current != 2 || !r.Healthy() {
		t.Errorf("current = %d, healthy = %v; want 2, true", r.Current, r.Healthy())
	}

	// 100 days later, holder 2 is overdue and the set is no longer healthy.
	r = l.Status(t0.Add(100 * day))
	if r.Holders[1].State != StateOverdue || r.Current != 1 || r.Healthy() {
		t.Errorf("after 100 days: holder 2 %q, current %d, healthy %v", r.Holders[1].State, r.Current, r.Healthy())
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	l, shares, secret := fixture(t)
	c, _ := l.IssueChallenge(3, t0)
	path := filepath.Join(t.TempDir(), "ledger.json")
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := l.Save(path); err != nil { // overwriting must work too
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := loaded.Verify(3, answer(t, shares[2], c), t0); err != nil || res.Outcome != Verified {
		t.Fatalf("open challenge did not survive save and load: %+v, %v", res, err)
	}
	if ok, err := loaded.MatchesSecret(secret); err != nil || !ok {
		t.Fatalf("MatchesSecret = %v, %v", ok, err)
	}
	secret[0] ^= 1
	if ok, _ := loaded.MatchesSecret(secret); ok {
		t.Fatal("a wrong secret matched the fingerprint")
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

func TestLoadRejectsBadLedgers(t *testing.T) {
	l, _, _ := fixture(t)
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := l.Save(good); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(good)
	cases := map[string]string{
		"not json":      "{",
		"wrong format":  strings.Replace(string(data), FormatName, "something-else", 1),
		"bad set ID":    strings.Replace(string(data), l.SetID, "zz", 1),
		"bad check key": strings.Replace(string(data), l.Holders[0].CheckKey, "abcd", 1),
		"wrong total":   strings.Replace(string(data), `"total": 3`, `"total": 4`, 1),
		"old version":   strings.Replace(string(data), `"version": 3`, `"version": 2`, 1),
		"no seed":       strings.Replace(string(data), l.SigningSeed, "", 1),
		"no lock key":   strings.Replace(string(data), l.LockKey, "", 1),
	}
	for name, content := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		os.WriteFile(path, []byte(content), 0o600)
		if _, err := Load(path); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", name, err)
		}
	}
}

func TestNewRejectsBadInput(t *testing.T) {
	var id [share.SetIDSize]byte
	keys := make([]checkin.Key, 3)
	fp := make([]byte, checkin.FingerprintSize)
	lk := []byte{1, 2, 3}
	seed := make([]byte, 32)
	if _, err := New(id, 1, 2, keys, []string{"only one"}, fp, lk, seed, 365, t0); err == nil {
		t.Error("label count mismatch accepted")
	}
	if _, err := New(id, 1, 2, keys, nil, fp, lk, seed, 0, t0); err == nil {
		t.Error("zero interval accepted")
	}
	if _, err := New(id, 1, 4, keys, nil, fp, lk, seed, 365, t0); err == nil {
		t.Error("threshold above total accepted")
	}
	if _, err := New(id, 1, 2, keys, nil, fp, nil, seed, 365, t0); err == nil {
		t.Error("missing lock key accepted")
	}
	if _, err := New(id, 1, 2, keys, nil, fp, lk, seed[:10], 365, t0); err == nil {
		t.Error("a short signing seed was accepted")
	}
}

func TestRecordKit(t *testing.T) {
	l, _, _ := fixture(t)
	dir := t.TempDir()
	a, b, copyOfA := filepath.Join(dir, "a.sckit"), filepath.Join(dir, "b.sckit"), filepath.Join(dir, "backup", "a.sckit")
	l.RecordKit("aa", a, 1, t0)
	l.RecordKit("bb", b, 1, t0)
	// A copy of kit a (same ID) at another path gets its own record; the
	// original's record stays.
	l.RecordKit("aa", copyOfA, 1, t0)
	if len(l.Kits) != 3 || l.Kits[0].Path != a || l.Kits[2].Path != copyOfA {
		t.Fatalf("after recording a copy: %+v", l.Kits)
	}
	// A new kit locked to a path already recorded replaces that record.
	l.RecordKit("cc", b, 1, t0.Add(day))
	if len(l.Kits) != 3 || l.Kits[1].ID != "cc" || !l.Kits[1].Locked.Equal(t0.Add(day)) {
		t.Fatalf("after re-locking to the same path: %+v", l.Kits)
	}
}

// A typo in a code (not six digits) uses no attempt.
func TestMalformedCodeUsesNoAttempt(t *testing.T) {
	l, _, _ := fixture(t)
	l.IssueChallenge(1, t0)
	for _, typo := range []string{"", "12345", "1234567", "12a456", "123 45"} {
		if _, err := l.Verify(1, typo, t0); !errors.Is(err, ErrMalformedCode) {
			t.Errorf("Verify(%q) error = %v, want ErrMalformedCode", typo, err)
		}
	}
	if h, _ := l.Holder(1); h.Pending == nil || h.Pending.Attempts != 0 {
		t.Fatal("a malformed code used up an attempt")
	}
}

// Preparing a challenge changes nothing until it is opened.
func TestPrepareAndOpenChallenge(t *testing.T) {
	l, shares, _ := fixture(t)
	first, _ := l.IssueChallenge(1, t0)
	c, err := l.PrepareChallenge(1)
	if err != nil || c == first {
		t.Fatalf("PrepareChallenge = %q, %v", c, err)
	}
	if h, _ := l.Holder(1); h.Pending.Challenge != first {
		t.Fatal("preparing a challenge replaced the open one")
	}
	if err := l.OpenChallenge(1, c, t0); err != nil {
		t.Fatal(err)
	}
	if err := l.OpenChallenge(1, c, t0); err == nil {
		t.Error("the same challenge was opened twice")
	}
	if res, _ := l.Verify(1, answer(t, shares[0], c), t0); res.Outcome != Verified {
		t.Error("the opened challenge did not verify")
	}
}

func TestExpiredChallengeShownAsExpired(t *testing.T) {
	l, _, _ := fixture(t)
	l.IssueChallenge(1, t0)
	st := l.Status(t0.Add(ChallengeLifetime + time.Hour)).Holders[0]
	if st.Pending || st.Emailed || !st.Expired {
		t.Errorf("status of an expired challenge: %+v", st)
	}
}

func TestEmailedChallenges(t *testing.T) {
	l, shares, _ := fixture(t)
	if err := l.MarkEmailed(1, "<m1@x>", t0); !errors.Is(err, ErrNoPending) {
		t.Errorf("marking without a challenge: %v", err)
	}
	if _, err := l.IssueChallenge(1, t0); err != nil {
		t.Fatal(err)
	}
	if err := l.MarkEmailed(1, "<m1@x>", t0); err != nil {
		t.Fatal(err)
	}
	if st := l.Status(t0).Holders[0]; !st.Emailed || !st.Pending {
		t.Errorf("status = %+v", st)
	}
	if l.ReplySeen(1, "<r1@x>") {
		t.Error("an unread reply counted as seen")
	}
	l.MarkReplySeen(1, "<r1@x>", "no code found", t0)
	if !l.ReplySeen(1, "<r1@x>") {
		t.Error("a read reply was not remembered")
	}
	// A new challenge starts with a clean slate.
	c2, _ := l.IssueChallenge(1, t0)
	if l.ReplySeen(1, "<r1@x>") || l.Status(t0).Holders[0].Emailed {
		t.Error("a new challenge kept the old one's email state")
	}
	if res, _ := l.Verify(1, answer(t, shares[0], c2), t0); res.Outcome != Verified {
		t.Error("check-in after emailing failed")
	}
}

func TestBundles(t *testing.T) {
	l, _, _ := fixture(t)
	l.RecordKit("aa", "a.sckit", 1, t0)
	l.RecordKit("old", "old.sckit", 0, t0) // a kit from an earlier epoch is not current
	if got := l.MissingFromBundles(); len(got["aa"]) != 3 || len(got) != 1 {
		t.Fatalf("before any bundle: %v", got)
	}
	if err := l.RecordBundle(2, []string{"aa"}, t0); err != nil {
		t.Fatal(err)
	}
	if got := l.MissingFromBundles(); fmt.Sprint(got["aa"]) != "[1 3]" {
		t.Errorf("after bundling holder 2: %v", got)
	}
	l.RecordKit("bb", "b.sckit", 1, t0)
	if got := l.MissingFromBundles(); len(got["bb"]) != 3 {
		t.Errorf("a new kit should be missing from every bundle: %v", got)
	}
	if err := l.RecordBundle(9, nil, t0); !errors.Is(err, ErrUnknownHolder) {
		t.Errorf("unknown holder: %v", err)
	}
	h, _ := l.Holder(2)
	if h.LastBundle == nil || !h.LastBundle.Equal(t0) {
		t.Error("bundle date not recorded")
	}
}

func TestAdvance(t *testing.T) {
	l, shares, _ := fixture(t)
	c, _ := l.IssueChallenge(1, t0)
	l.Verify(1, answer(t, shares[0], c), t0)
	l.RecordKit("aa", "a.sckit", 1, t0)
	l.RecordKit("bb", "b.sckit", 1, t0)
	oldLock, oldFP := l.LockKey, l.SecretCheck
	l.Mail = &MailSettings{From: "o@example.com", SMTP: "s:587", IMAP: "i:993"}
	l.Holders[0].Email = "one@example.org"
	l.Holders[1].Email = "two@example.org"

	// A fresh split for epoch 2, with holder 2 removed and one added.
	secret := make([]byte, 32)
	rand.Read(secret)
	id, _ := l.SetIDBytes()
	parts, _ := shamir.Split(secret, 3, 2)
	var keys []checkin.Key
	for _, p := range parts {
		s := share.Share{SetID: id, Epoch: 2, Threshold: 2, Total: 3, Index: p.X}
		copy(s.Value[:], p.Y)
		k, _ := checkin.DeriveKey(s)
		keys = append(keys, k)
	}
	fp, _ := checkin.SecretFingerprint(secret, id)
	lockKey, _ := kit.LockKey(secret, id)
	later := t0.Add(30 * day)
	labels := []string{"Holder 1", "Holder 3", "Holder 4"}
	newSeed, _ := kit.SigningSeed(secret, id)
	if err := l.Advance(2, keys, labels, fp, lockKey, newSeed, "lost USB stick", []string{"a.sckit"}, later); err != nil {
		t.Fatal(err)
	}

	if l.Epoch != 2 || l.Total != 3 || l.LockKey == oldLock || l.SecretCheck == oldFP {
		t.Fatalf("ledger not advanced: epoch %d, total %d", l.Epoch, l.Total)
	}
	if !l.Created.Equal(t0) || !l.EpochStarted.Equal(later) {
		t.Errorf("created %v, epoch started %v", l.Created, l.EpochStarted)
	}
	if got := strings.Join(l.Labels(), ","); got != "Holder 1,Holder 3,Holder 4" {
		t.Errorf("labels = %s", got)
	}
	if l.Mail == nil || l.Holders[0].Email != "one@example.org" || l.Holders[1].Email != "" {
		t.Errorf("mail settings or continuing holder's address not carried over: %+v, %q, %q",
			l.Mail, l.Holders[0].Email, l.Holders[1].Email)
	}
	if len(l.Retired) != 1 || l.Retired[0].Epoch != 1 || l.Retired[0].Reason != "lost USB stick" ||
		strings.Join(l.Retired[0].Holders, ",") != "Holder 1,Holder 2,Holder 3" {
		t.Errorf("retired = %+v", l.Retired)
	}
	if l.Kits[0].Epoch != 2 || l.Kits[1].Epoch != 1 {
		t.Errorf("kit epochs = %d, %d; want 2 (re-wrapped) and 1 (not)", l.Kits[0].Epoch, l.Kits[1].Epoch)
	}
	// Everyone starts the new epoch unchecked, due from the reshare date.
	r := l.Status(later)
	for _, h := range r.Holders {
		if h.State != StateNever || !h.NextDue.Equal(later) {
			t.Errorf("holder %d: %q, due %v", h.Index, h.State, h.NextDue)
		}
	}
	// The ledger still saves and loads.
	path := filepath.Join(t.TempDir(), "ledger.json")
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	// An invalid advance leaves the ledger alone.
	before := *l
	if err := l.Advance(9, keys, labels, fp, lockKey, newSeed, "", nil, later); err == nil {
		t.Error("threshold above total accepted")
	}
	if l.Epoch != before.Epoch || l.LockKey != before.LockKey {
		t.Error("a failed advance changed the ledger")
	}
}

func TestCalendar(t *testing.T) {
	l, shares, _ := fixture(t)
	l.Holders[0].Label = "Holder 1; the family, etc."
	c, _ := l.IssueChallenge(2, t0)
	l.Verify(2, answer(t, shares[1], c), t0)

	ics := l.Calendar(t0)
	if !strings.HasPrefix(ics, "BEGIN:VCALENDAR\r\n") || !strings.HasSuffix(ics, "END:VCALENDAR\r\n") {
		t.Fatal("not a calendar file")
	}
	if n := strings.Count(ics, "BEGIN:VEVENT"); n != 3 {
		t.Fatalf("%d events, want 3", n)
	}
	if !strings.Contains(ics, `SUMMARY:Share check-in: Holder 1\; the family\, etc.`) {
		t.Error("label not escaped")
	}
	// Holder 2 passed today, so their event is a year out; the others are due
	// now. Dates are the owner's local calendar days.
	if !strings.Contains(ics, "DTSTART;VALUE=DATE:"+t0.AddDate(1, 0, 0).Local().Format("20060102")) ||
		strings.Count(ics, "DTSTART;VALUE=DATE:"+t0.Local().Format("20060102")) != 2 {
		t.Errorf("unexpected dates in:\n%s", ics)
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(ics, "\r\n"), "\r\n") {
		if len(line) > 75 {
			t.Errorf("line longer than 75 bytes: %q", line)
		}
	}
	if strings.Contains(strings.ReplaceAll(ics, "\r\n", ""), "\n") {
		t.Error("bare newline in calendar file")
	}
}

func TestFoldKeepsCharactersWhole(t *testing.T) {
	long := "SUMMARY:" + strings.Repeat("é", 60)
	folded := fold(long)
	if strings.ReplaceAll(folded, "\r\n ", "") != long {
		t.Fatal("unfolding does not give back the original line")
	}
	for part := range strings.SplitSeq(folded, "\r\n") {
		if len(part) > 75 {
			t.Errorf("part of %d bytes", len(part))
		}
		if !strings.HasPrefix(part, " ") && part != folded[:len(part)] {
			t.Errorf("continuation without leading space: %q", part)
		}
	}
}
