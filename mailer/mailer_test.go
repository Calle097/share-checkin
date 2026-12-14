package mailer

import (
	"net"
	"strings"
	"testing"
	"time"

	"share-checkin/mailer/mailtest"
)

const (
	user = "owner@example.com"
	pass = "abcd efgh ijkl mnop"
)

func settings(tl mailtest.TLS, smtpAddr, imapAddr string) Settings {
	return Settings{From: "Owner <owner@example.com>", SMTP: smtpAddr, IMAP: imapAddr, RootCAs: tl.Roots}
}

func TestSendWithSTARTTLS(t *testing.T) {
	tl := mailtest.NewTLS(t)
	srv := mailtest.StartSMTP(t, tl, user, pass, mailtest.StartTLS)
	s := settings(tl, srv.Addr, "127.0.0.1:1")
	id := NewMessageID(s.From)
	msg := Message{To: "Holder <holder@example.org>", Subject: "Share check-in [AB12-CD34 v1 #2]",
		Body: "Hi,\nType in this number: 123-456-7897\n.a line starting with a dot\n", MessageID: id}
	if err := Send(s, pass, msg); err != nil {
		t.Fatal(err)
	}
	got := srv.Messages()
	if len(got) != 1 {
		t.Fatalf("%d messages received", len(got))
	}
	m := string(got[0])
	for _, want := range []string{`From: "Owner" <owner@example.com>`, `To: "Holder" <holder@example.org>`,
		"Subject: Share check-in [AB12-CD34 v1 #2]", "Message-ID: " + id, "Content-Type: text/plain; charset=utf-8",
		"\r\nType in this number: 123-456-7897\r\n", "\r\n.a line starting with a dot\r\n"} {
		if !strings.Contains(m, want) {
			t.Errorf("message lacks %q:\n%s", want, m)
		}
	}
	if strings.Contains(strings.ReplaceAll(m, "\r\n", ""), "\n") {
		t.Error("bare line feed in the message")
	}
	if !strings.HasSuffix(id, "@example.com>") {
		t.Errorf("Message-ID %s is not in the sender's domain", id)
	}
}

// A server that accepts the message but hangs up instead of answering QUIT
// still counts as a successful send: the message was delivered.
func TestSendSucceedsWhenQuitFails(t *testing.T) {
	tl := mailtest.NewTLS(t)
	srv := mailtest.StartSMTP(t, tl, user, pass, mailtest.StartTLS)
	srv.SetDropOnQuit(true)
	s := settings(tl, srv.Addr, "127.0.0.1:1")
	if err := Send(s, pass, Message{To: "h@example.org", Subject: "x", Body: "y", MessageID: "<a@b>"}); err != nil {
		t.Fatalf("Send = %v, want success (the message was accepted)", err)
	}
	if len(srv.Messages()) != 1 {
		t.Fatal("message not received")
	}
}

// A server that accepts the connection and then says nothing must not make
// Send hang.
func TestSendTimesOut(t *testing.T) {
	old := timeout
	timeout = 300 * time.Millisecond
	t.Cleanup(func() { timeout = old })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close() // hold the connection open, silently
		}
	}()
	tl := mailtest.NewTLS(t)
	start := time.Now()
	err = Send(settings(tl, l.Addr().String(), "127.0.0.1:1"), pass, Message{To: "h@example.org", Subject: "x", Body: "y", MessageID: "<a@b>"})
	if err == nil {
		t.Fatal("Send succeeded against a silent server")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Send took %v; it should give up after its deadline", d)
	}
}

// Nothing in the From or To setting can add a header line.
func TestAddressesCantInjectHeaders(t *testing.T) {
	tl := mailtest.NewTLS(t)
	srv := mailtest.StartSMTP(t, tl, user, pass, mailtest.StartTLS)
	s := settings(tl, srv.Addr, "127.0.0.1:1")
	s.From = "owner@example.com (x\r\nBcc: evil@example.net)"
	s.Username = user
	if err := Send(s, pass, Message{To: "Åsa <h@example.org>", Subject: "x", Body: "y", MessageID: "<a@b>"}); err != nil {
		t.Fatal(err)
	}
	m := string(srv.Messages()[0])
	if strings.Contains(m, "Bcc:") {
		t.Errorf("a header was injected:\n%s", m)
	}
	if !strings.Contains(m, "To: =?utf-8?") {
		t.Errorf("the non-ASCII name was not encoded:\n%s", m)
	}
}

func TestSendWithImplicitTLS(t *testing.T) {
	tl := mailtest.NewTLS(t)
	srv := mailtest.StartSMTP(t, tl, user, pass, mailtest.ImplicitTLS)
	s := settings(tl, srv.Addr, "127.0.0.1:1")
	s.SMTPImplicitTLS = true
	if err := Send(s, pass, Message{To: "h@example.org", Subject: "x", Body: "y", MessageID: NewMessageID(s.From)}); err != nil {
		t.Fatal(err)
	}
	if len(srv.Messages()) != 1 {
		t.Fatal("message not received")
	}
}

func TestSendRefusals(t *testing.T) {
	tl := mailtest.NewTLS(t)
	plain := mailtest.StartSMTP(t, tl, user, pass, mailtest.NoTLS)
	s := settings(tl, plain.Addr, "127.0.0.1:1")
	ok := Message{To: "h@example.org", Subject: "x", Body: "y", MessageID: "<a@b>"}
	if err := Send(s, pass, ok); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("server without TLS: %v", err)
	}
	if len(plain.Messages()) != 0 {
		t.Error("a message was sent without encryption")
	}

	srv := mailtest.StartSMTP(t, tl, user, pass, mailtest.StartTLS)
	s = settings(tl, srv.Addr, "127.0.0.1:1")
	if err := Send(s, "wrong", ok); err == nil {
		t.Error("wrong password accepted")
	}
	untrusted := s
	untrusted.RootCAs = nil // the system doesn't trust the test certificate
	if err := Send(untrusted, pass, ok); err == nil {
		t.Error("an untrusted certificate was accepted")
	}
	injected := ok
	injected.Subject = "x\r\nBcc: someone@example.net"
	if err := Send(s, pass, injected); err == nil {
		t.Error("a header with a line break was accepted")
	}
	if len(srv.Messages()) != 0 {
		t.Error("a refused message was sent anyway")
	}
}

const replyPlain = "From: Holder <holder@example.org>\r\n" +
	"To: owner@example.com\r\n" +
	"Subject: Re: Share check-in [AB12-CD34 v1 #2]\r\n" +
	"Message-ID: <r1@example.org>\r\n" +
	"In-Reply-To: <sent1.share-checkin@example.com>\r\n" +
	"Date: Mon, 14 Dec 2026 13:00:00 +0100\r\n" +
	"Authentication-Results: mx.example.com; dmarc=pass\r\n" +
	"\r\n" +
	"674 623\r\n" +
	"\r\n" +
	"On Mon, 14 Dec 2026 at 12:00, Owner <owner@example.com> wrote:\r\n" +
	"> Type in this number: 123-456-7897\r\n"

const replyMultipart = "From: holder@example.org\r\n" +
	"Subject: Re: Share check-in [AB12-CD34 v1 #2]\r\n" +
	"Message-ID: <r2@example.org>\r\n" +
	"References: <other@x> <sent1.share-checkin@example.com>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/alternative; boundary=\"b1\"\r\n" +
	"\r\n" +
	"--b1\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Transfer-Encoding: quoted-printable\r\n" +
	"\r\n" +
	"Code: 111 =\r\n222\r\n" +
	"--b1\r\n" +
	"Content-Type: text/html; charset=utf-8\r\n" +
	"\r\n" +
	"<p>Code: 111 222</p>\r\n" +
	"--b1--\r\n"

const replyBase64HTML = "From: holder@example.org\r\n" +
	"Subject: Re: Share check-in [AB12-CD34 v1 #2]\r\n" +
	"Message-ID: <r3@example.org>\r\n" +
	"Content-Type: text/html; charset=utf-8\r\n" +
	"Content-Transfer-Encoding: base64\r\n" +
	"\r\n" +
	"PGRpdj4zMzMgNDQ0PGJyPjwvZGl2Pg==\r\n" // <div>333 444<br></div>

const unrelated = "From: shop@example.net\r\nSubject: Your order\r\nMessage-ID: <u@x>\r\n\r\nCode 999999\r\n"

func TestFetchReplies(t *testing.T) {
	tl := mailtest.NewTLS(t)
	srv := mailtest.StartIMAP(t, tl, user, pass)
	for _, m := range []string{replyPlain, unrelated, replyMultipart, replyBase64HTML} {
		srv.Add([]byte(m))
	}
	s := settings(tl, "127.0.0.1:1", srv.Addr)
	replies, err := FetchReplies(s, pass, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "[AB12-CD34 v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(replies) != 3 {
		t.Fatalf("%d replies, want 3 (the unrelated message must not match)", len(replies))
	}
	r := replies[0]
	if r.From != "holder@example.org" || r.MessageID != "<r1@example.org>" || !r.Refers("<sent1.share-checkin@example.com>") ||
		r.FailsAuth() || r.Date.IsZero() {
		t.Errorf("first reply: %+v", r)
	}
	if !replies[1].Refers("<sent1.share-checkin@example.com>") {
		t.Error("References header not used")
	}
	// The fake server says it received the first reply at its Date; the
	// server's time is what When reports.
	if !r.Received.Equal(r.Date) || !r.When().Equal(r.Received) {
		t.Errorf("receive time %v, Date %v, When %v", r.Received, r.Date, r.When())
	}
	codes := []string{"674623", "111222", "333444"}
	for i, want := range codes {
		if got, ok := ExtractCode(replies[i].Text); !ok || got != want {
			t.Errorf("reply %d: code %q, %v; want %s (text %q)", i+1, got, ok, want, replies[i].Text)
		}
	}
	if srv.TriedToChange() {
		t.Error("the client tried to change the mailbox")
	}
	if _, err := FetchReplies(s, "wrong", time.Now(), "x"); err == nil {
		t.Error("wrong password accepted")
	}
}

// An oversized message is read only as far as its header; it doesn't stop
// the others being read.
func TestOversizedMessageIsSkipped(t *testing.T) {
	old := maxLiteral
	maxLiteral = 2000
	t.Cleanup(func() { maxLiteral = old })
	tl := mailtest.NewTLS(t)
	srv := mailtest.StartIMAP(t, tl, user, pass)
	srv.Add([]byte(replyPlain))
	srv.Add([]byte("From: holder@example.org\r\nSubject: Re: Share check-in [AB12-CD34 v1 #2]\r\nIn-Reply-To: <big@example.com>\r\n\r\n" + strings.Repeat("x", 5000)))
	srv.Add([]byte(replyBase64HTML))
	replies, err := FetchReplies(settings(tl, "127.0.0.1:1", srv.Addr), pass, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "[AB12-CD34 v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(replies) != 3 || replies[0].TooLarge || !replies[1].TooLarge || replies[2].TooLarge {
		t.Fatalf("replies = %+v", replies)
	}
	if big := replies[1]; big.From != "holder@example.org" || !big.Refers("<big@example.com>") || big.Text != "" {
		t.Errorf("the oversized message's header wasn't read: %+v", big)
	}
	if c, ok := ExtractCode(replies[2].Text); !ok || c != "333444" {
		t.Errorf("the message after the oversized one: %q, %v", c, ok)
	}
}

func TestExtractCode(t *testing.T) {
	ok := map[string]string{
		"674623":                     "674623",
		"674 623":                    "674623",
		"Here you go: 674-623. Bye!": "674623",
		"Hi!\n\nThe code is 674 623\n\nSent from my phone":             "674623",
		"674623\n\n> Type in this number: 999-736-1416":                "674623",
		"674623\n-----Original Message-----\nFrom: x\nNumber: 123 456": "674623",
		"674623\nOn Monday, Owner wrote:\n123456":                      "674623",
		"674623\n674623": "674623", // the same code twice is still one code
	}
	for text, want := range ok {
		if got, found := ExtractCode(text); !found || got != want {
			t.Errorf("ExtractCode(%q) = %q, %v; want %s", text, got, found, want)
		}
	}
	bad := []string{
		"",
		"I couldn't open the page",
		"999-736-1416",               // the challenge itself, not a code
		"12345",                      // too short
		"1234567",                    // too long
		"674 623 or maybe 111 222",   // two different codes
		"674623, call me on 555 123", // a second six-digit number
		"> 674623",                   // only in quoted text
		// Numbers that only look like codes, in replies without one:
		"Set AB12-3456, version 1",     // a set label
		"See you 14.12.26 then",        // a short date
		"Sent: 14 december 2026 12:00", // year and hour
		"Ref #000000 and 12/3456",      // a reference or colour, a fraction
		"Code: 674.623",                // dots are for dates, not codes
		"Can't find it today.\n\n-----Ursprungligt meddelande-----\nFrån: Owner\nSkickat: den 14 december 2026 12:00\nType in this number: 999-736-1416",
		"Heute nicht.\n\nAm 14.12.26 um 12:00 schrieb Owner <owner@example.com>:\n> 123 456",
	}
	for _, text := range bad {
		if got, found := ExtractCode(text); found {
			t.Errorf("ExtractCode(%q) = %q; want no code", text, got)
		}
	}
	// A number that also appears in the email that was sent never counts.
	if got, found := ExtractCode("123 456", "123456"); found {
		t.Errorf("an excluded number was taken as the code: %q", got)
	}
	if got, found := ExtractCode("674 623 (not 123 456)", "123456"); !found || got != "674623" {
		t.Errorf("with one number excluded: %q, %v", got, found)
	}
}

func TestStripTagsDropsStylesAndScripts(t *testing.T) {
	html := `<html><head><style>p{color:#000000}</style><title>123456</title></head>` +
		`<body><script>var x = "222333";</script><div>Thanks!</div></body></html>`
	text := stripTags(html)
	if strings.Contains(text, "000000") || strings.Contains(text, "222333") || strings.Contains(text, "123456") {
		t.Errorf("hidden content kept: %q", text)
	}
	if !strings.Contains(text, "Thanks!") {
		t.Errorf("visible text lost: %q", text)
	}
}

func TestFailsAuth(t *testing.T) {
	if !(Reply{AuthResults: "mx.example.com; spf=pass; dmarc=fail (p=reject)"}).FailsAuth() {
		t.Error("dmarc=fail not detected")
	}
	if (Reply{AuthResults: "mx.example.com; dmarc=pass"}).FailsAuth() || (Reply{}).FailsAuth() {
		t.Error("a passing or missing result counted as failing")
	}
}

func TestSettingsValidate(t *testing.T) {
	good := Settings{From: "o@example.com", SMTP: "smtp.example.com:587", IMAP: "imap.example.com:993"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Settings{
		{From: "not an address", SMTP: good.SMTP, IMAP: good.IMAP},
		{From: good.From, SMTP: "smtp.example.com", IMAP: good.IMAP},
		{From: good.From, SMTP: good.SMTP, IMAP: ""},
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
