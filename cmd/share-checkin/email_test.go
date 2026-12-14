package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/mail"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"share-checkin/checkin"
	"share-checkin/ledger"
	"share-checkin/mailer"
	"share-checkin/mailer/mailtest"
)

const (
	mailUser = "owner@example.com"
	mailPass = "abcd efgh ijkl mnop"
)

// sentTo finds the email sent to an address among the fake server's
// messages and returns its Message-ID and the challenge in it.
func sentTo(t *testing.T, msgs [][]byte, addr string) (id, challenge string) {
	t.Helper()
	for _, raw := range msgs {
		m, err := mail.ReadMessage(strings.NewReader(string(raw)))
		if err != nil || !strings.Contains(m.Header.Get("To"), addr) {
			continue
		}
		return m.Header.Get("Message-ID"), challengeRE.FindString(string(raw))
	}
	t.Fatalf("no email sent to %s", addr)
	return "", ""
}

// replyCount numbers the test replies, so each has its own Message-ID. (The
// clock is too coarse on some systems to tell replies made in a row apart.)
var replyCount atomic.Int64

func replyMsg(from, inReplyTo, subject, body string, extra ...string) []byte {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + mailUser + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString(fmt.Sprintf("Message-ID: <reply-%d.%s>\r\n", replyCount.Add(1), strings.ReplaceAll(from, "@", ".")))
	if inReplyTo != "" {
		b.WriteString("In-Reply-To: " + inReplyTo + "\r\n")
	}
	b.WriteString("Date: Tue, 15 Dec 2026 09:00:00 +0000\r\n")
	for _, h := range extra {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n" + strings.ReplaceAll(body, "\n", "\r\n") + "\r\n")
	return []byte(b.String())
}

func TestEmailCheckIns(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	tl := mailtest.NewTLS(t)
	smtpSrv := mailtest.StartSMTP(t, tl, mailUser, mailPass, mailtest.StartTLS)
	imapSrv := mailtest.StartIMAP(t, tl, mailUser, mailPass)
	old := mailRoots
	mailRoots = tl.Roots
	t.Cleanup(func() { mailRoots = old })

	dir := filepath.Join(t.TempDir(), "set")
	mustCLI(t, "split", "-out", dir, "-labels", "Holder A,Holder B,Holder C")
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")

	// Without the password, nothing is sent.
	mustCLI(t, "email-setup", "-ledger", ledgerPath, "-from", "Owner <"+mailUser+">", "-smtp", smtpSrv.Addr, "-imap", imapSrv.Addr)
	for i, addr := range []string{"a@example.org", "B@Example.org", "c@example.org"} {
		mustCLI(t, "holder-email", "-ledger", ledgerPath, "-holder", fmt.Sprint(i+1), "-email", addr)
	}
	t.Setenv(mailPasswordEnv, "")
	if _, errOut, code := cli(t, "email-send", "-ledger", ledgerPath); code == 0 || !strings.Contains(errOut, mailPasswordEnv) {
		t.Fatalf("email-send without a password: exit %d, %s", code, errOut)
	}
	t.Setenv(mailPasswordEnv, mailPass)

	out := mustCLI(t, "email-send", "-ledger", ledgerPath)
	if strings.Count(out, "Emailed a check-in") != 3 {
		t.Fatalf("email-send output:\n%s", out)
	}
	msgs := smtpSrv.Messages()
	for _, raw := range msgs {
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(m.Body)
		body := string(b)
		if !strings.Contains(body, "Type in this number") {
			t.Fatalf("not the check-in email's body:\n%s", body)
		}
		if c := mailer.Candidates(body); len(c) > 0 {
			t.Errorf("a check-in email contains code-like numbers %v, which a quoted reply could be mistaken for:\n%s", c, body)
		}
		if strings.Contains(strings.ToLower(string(raw)), "http") {
			t.Error("a check-in email contains a link")
		}
	}
	idA, chA := sentTo(t, msgs, "a@example.org")
	idB, chB := sentTo(t, msgs, "b@example.org")
	idC, _ := sentTo(t, msgs, "c@example.org")

	answer := func(holder int, challenge string) string {
		s, err := readShare(shareFile(dir, holder))
		if err != nil {
			t.Fatal(err)
		}
		code, err := checkin.Answer(s, challenge)
		if err != nil {
			t.Fatal(err)
		}
		return checkin.FormatResponse(code)
	}
	subj := func(n int) string { return fmt.Sprintf("Re: Share check-in [%s v1 #%d]", setLabel(t, ledgerPath), n) }

	// A answers correctly, quoting the original underneath.
	imapSrv.Add(replyMsg("a@example.org", idA, subj(1),
		answer(1, chA)+"\n\nOn Mon, Owner <owner@example.com> wrote:\n> Type in this number: "+chA))
	// B's reply has two numbers in it; a forged "B" fails DMARC.
	imapSrv.Add(replyMsg("b@example.org", idB, subj(2), "Is it 111 222 or 333 444?"))
	imapSrv.Add(replyMsg("b@example.org", idB, subj(2), "000 000", "Authentication-Results: mx.example.com; dmarc=fail"))
	// Someone else replies about C.
	imapSrv.Add(replyMsg("mallory@example.net", idC, subj(3), "000 000"))

	out = mustCLI(t, "email-check", "-ledger", ledgerPath)
	for _, want := range []string{
		"Passed: Holder A",
		"Couldn't read exactly one code in Holder B's reply",
		"probably forged",
		"from mallory@example.net",
		"Still waiting for: Holder B, Holder C",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("email-check output lacks %q:\n%s", want, out)
		}
	}
	l, _ := loadLedger(ledgerPath, "")
	for _, n := range []int{2, 3} {
		if h, _ := l.Holder(n); h.Pending == nil || h.Pending.Attempts != 0 {
			t.Errorf("holder %d: an attempt was used up by a reply that should have been set aside", n)
		}
	}

	// Running again reads nothing twice.
	if out := mustCLI(t, "email-check", "-ledger", ledgerPath); !strings.Contains(out, "No new replies") {
		t.Errorf("second email-check:\n%s", out)
	}

	// B answers properly; C answers wrongly from their own address.
	imapSrv.Add(replyMsg("b@example.org", idB, subj(2), "Sorry! "+answer(2, chB)))
	wrong := "000 001"
	imapSrv.Add(replyMsg("c@example.org", idC, subj(3), wrong))
	out = mustCLI(t, "email-check", "-ledger", ledgerPath)
	if !strings.Contains(out, "Passed: Holder B") || !strings.Contains(out, "Wrong code from Holder C") {
		t.Errorf("third email-check:\n%s", out)
	}

	status := mustCLI(t, "status", "-ledger", ledgerPath)
	if !strings.Contains(status, "2 of 3 holders passed") || !strings.Contains(status, "(challenge emailed)") {
		t.Errorf("status:\n%s", status)
	}
	// Nobody else is due, and C is still waiting on their emailed check-in.
	if out := mustCLI(t, "email-send", "-ledger", ledgerPath); !strings.Contains(out, "No check-ins needed sending") ||
		!strings.Contains(out, "Holder C already has an emailed check-in waiting") {
		t.Errorf("email-send with nobody due:\n%s", out)
	}
	if len(smtpSrv.Messages()) != 3 {
		t.Error("extra emails were sent")
	}
	if imapSrv.TriedToChange() {
		t.Error("email-check tried to change the mailbox")
	}
}

func TestEmailEdgeCases(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	tl := mailtest.NewTLS(t)
	smtpSrv := mailtest.StartSMTP(t, tl, mailUser, mailPass, mailtest.StartTLS)
	imapSrv := mailtest.StartIMAP(t, tl, mailUser, mailPass)
	old := mailRoots
	mailRoots = tl.Roots
	t.Cleanup(func() { mailRoots = old })

	dir := filepath.Join(t.TempDir(), "set")
	mustCLI(t, "split", "-out", dir, "-labels", "Holder A,Holder B,Holder C")
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	mustCLI(t, "email-setup", "-ledger", ledgerPath, "-from", "Owner <"+mailUser+">", "-smtp", smtpSrv.Addr, "-imap", imapSrv.Addr)
	for i, addr := range []string{"a@example.org", "b@example.org", "c@example.org"} {
		mustCLI(t, "holder-email", "-ledger", ledgerPath, "-holder", fmt.Sprint(i+1), "-email", addr)
	}
	pending := func(n int) string {
		t.Helper()
		l, err := loadLedger(ledgerPath, "")
		if err != nil {
			t.Fatal(err)
		}
		h, _ := l.Holder(n)
		if h.Pending == nil {
			return ""
		}
		return h.Pending.Challenge
	}

	// Holder B is in the middle of an in-person check-in: a plain email-send
	// leaves it alone.
	mustCLI(t, "challenge", "-ledger", ledgerPath, "-holder", "2")
	inPerson := pending(2)
	t.Setenv(mailPasswordEnv, mailPass)
	out := mustCLI(t, "email-send", "-ledger", ledgerPath)
	if strings.Count(out, "Emailed a check-in") != 2 || !strings.Contains(out, "Holder B has an open in-person check-in") {
		t.Errorf("email-send with an in-person check-in open:\n%s", out)
	}
	if pending(2) != inPerson {
		t.Error("email-send replaced an in-person check-in")
	}

	// A send that fails leaves the open check-in as it was. Naming the
	// holder twice sends (or tries) once.
	t.Setenv(mailPasswordEnv, "wrong password")
	out = mustCLI(t, "email-send", "-ledger", ledgerPath, "-holders", "2,2")
	if strings.Count(out, "Could not email Holder B") != 1 {
		t.Errorf("failed send:\n%s", out)
	}
	if pending(2) != inPerson {
		t.Error("a failed email replaced the open check-in")
	}
	t.Setenv(mailPasswordEnv, mailPass)

	msgs := smtpSrv.Messages()
	idA, chA := sentTo(t, msgs, "a@example.org")
	idC, chC := sentTo(t, msgs, "c@example.org")
	s, _ := readShare(shareFile(dir, 1))
	codeA, _ := checkin.Answer(s, chA)
	s, _ = readShare(shareFile(dir, 3))
	codeC, _ := checkin.Answer(s, chC)
	subj := func(n int) string { return fmt.Sprintf("Re: Share check-in [%s v1 #%d]", setLabel(t, ledgerPath), n) }

	// A writes a new email with the right subject and the right code, but
	// not as a reply: it is shown to the owner, never read for a code.
	imapSrv.Add(replyMsg("a@example.org", "", subj(1), checkin.FormatResponse(codeA)))
	// Someone else does the same: ignored without a word.
	imapSrv.Add(replyMsg("mallory@example.net", "", subj(3), checkin.FormatResponse(codeC)))
	// C's reply is too large to read.
	imapSrv.Add(replyMsg("c@example.org", idC, subj(3), strings.Repeat("x", 26<<20)))

	out = mustCLI(t, "email-check", "-ledger", ledgerPath)
	for _, want := range []string{
		"Holder A sent an email",
		"isn't a reply to the check-in email",
		"Holder C's reply",
		"too large to read",
		"-holder 1 -code <code>",
		"Still waiting for: Holder A, Holder C",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("email-check output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "mallory") || strings.Contains(out, "Passed") {
		t.Errorf("a message that isn't a reply was acted on:\n%s", out)
	}
	l, _ := loadLedger(ledgerPath, "")
	for _, n := range []int{1, 3} {
		if h, _ := l.Holder(n); h.Pending == nil || h.Pending.Attempts != 0 {
			t.Errorf("holder %d: an attempt was used", n)
		}
	}
	// None of it is reported twice; the proper reply then passes.
	imapSrv.Add(replyMsg("a@example.org", idA, subj(1), checkin.FormatResponse(codeA)))
	out = mustCLI(t, "email-check", "-ledger", ledgerPath)
	if !strings.Contains(out, "Passed: Holder A") || strings.Contains(out, "sent an email") || strings.Contains(out, "too large") {
		t.Errorf("second email-check:\n%s", out)
	}
}

// The check-in email never contains a number shaped like a code, whatever
// the set label, version, holder number and challenge. (Should one ever
// slip in, email-check also excludes the email's own numbers.)
func TestEmailBodyHasNoCodes(t *testing.T) {
	for i := range 5000 {
		id := make([]byte, 16)
		rand.Read(id)
		l := &ledger.Ledger{SetID: hex.EncodeToString(id), Epoch: uint32(1 + i%300)}
		h := &ledger.Holder{Index: 1 + i%255}
		c, err := checkin.NewChallenge()
		if err != nil {
			t.Fatal(err)
		}
		if got := mailer.Candidates(emailBody(l, h, c)); len(got) > 0 {
			t.Fatalf("set %s, version %d, holder %d, challenge %s: code-like numbers %v", l.SetLabel(), l.Epoch, h.Index, c, got)
		}
	}
}

func setLabel(t *testing.T, ledgerPath string) string {
	t.Helper()
	l, err := loadLedger(ledgerPath, "")
	if err != nil {
		t.Fatal(err)
	}
	return l.SetLabel()
}

func TestEmailCommandErrors(t *testing.T) {
	setClock(t, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "set")
	mustCLI(t, "split", "-out", dir)
	useKey(t, dir)
	ledgerPath := filepath.Join(dir, "ledger.json")
	t.Setenv(mailPasswordEnv, mailPass)
	cases := [][]string{
		{"email-send", "-ledger", ledgerPath},                                                          // no settings yet
		{"email-setup", "-ledger", ledgerPath, "-from", "nobody", "-smtp", "a:1", "-imap", "b:2"},      // bad from
		{"email-setup", "-ledger", ledgerPath, "-from", "o@example.com", "-smtp", "a", "-imap", "b:2"}, // no port
		{"holder-email", "-ledger", ledgerPath, "-holder", "1", "-email", "not an address"},
		{"holder-email", "-ledger", ledgerPath, "-holder", "9", "-email", "x@example.org"},
	}
	for _, args := range cases {
		if _, _, code := cli(t, args...); code == 0 {
			t.Errorf("%v succeeded", args)
		}
	}
	mustCLI(t, "email-setup", "-ledger", ledgerPath, "-from", "o@example.com", "-smtp", "127.0.0.1:1", "-imap", "127.0.0.1:1")
	if _, errOut, code := cli(t, "email-send", "-ledger", ledgerPath, "-holders", "1"); code == 0 || !strings.Contains(errOut, "no email address") {
		t.Errorf("sending to a holder without an address: exit %d, %s", code, errOut)
	}
	if out := mustCLI(t, "email-check", "-ledger", ledgerPath); !strings.Contains(out, "No emailed check-ins are waiting") {
		t.Errorf("email-check with nothing sent:\n%s", out)
	}
}
