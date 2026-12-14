// Package mailer sends check-in emails over SMTP and reads the replies over
// IMAP, using only Go's standard library: net/smtp for sending, and a small
// IMAP client written here (Go has none) for reading.
//
// It is deliberately narrow. It only ever sends plain-text messages with
// no links or attachments, it opens the mailbox read-only, and it needs
// TLS for everything. It signs in with a user name and password (an "app
// password" from the provider); providers that only allow OAuth sign-in
// are not supported by this proof of concept.
package mailer

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// Settings describes the owner's mail account. The password is never part
// of it: it is given separately, at run time.
type Settings struct {
	From     string `json:"from"`     // the owner's address, which holders reply to
	Username string `json:"username"` // sign-in name; usually the address itself
	SMTP     string `json:"smtp"`     // host:port
	IMAP     string `json:"imap"`     // host:port, TLS from the start (usually 993)

	// SMTPImplicitTLS means TLS from the start (usually port 465). Without
	// it, the connection must be upgraded with STARTTLS (usually port 587),
	// and sending is refused if the server doesn't offer it.
	SMTPImplicitTLS bool `json:"smtpImplicitTLS,omitempty"`

	// RootCAs replaces the system's certificate authorities. Only tests set
	// it, to trust their fake servers.
	RootCAs *x509.CertPool `json:"-"`
}

// Validate checks that the settings are complete.
func (s Settings) Validate() error {
	if _, err := mail.ParseAddress(s.From); err != nil {
		return fmt.Errorf("mailer: bad from address %q: %w", s.From, err)
	}
	for name, hp := range map[string]string{"SMTP": s.SMTP, "IMAP": s.IMAP} {
		if _, _, err := net.SplitHostPort(hp); err != nil {
			return fmt.Errorf("mailer: %s server must be host:port, got %q", name, hp)
		}
	}
	return nil
}

func (s Settings) user() string {
	if s.Username != "" {
		return s.Username
	}
	addr, _ := mail.ParseAddress(s.From)
	return addr.Address
}

func (s Settings) tlsConfig(hostport string) *tls.Config {
	host, _, _ := net.SplitHostPort(hostport)
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: s.RootCAs}
}

// timeout bounds connecting and each exchange; tests shorten it.
var timeout = 30 * time.Second

// Message is an outgoing plain-text email.
type Message struct {
	To        string
	Subject   string
	Body      string
	MessageID string // set by NewMessageID; replies refer to it
}

// NewMessageID returns a fresh Message-ID in the sender's domain.
func NewMessageID(from string) string {
	b := make([]byte, 16)
	rand.Read(b)
	domain := "share-checkin.invalid"
	if addr, err := mail.ParseAddress(from); err == nil {
		if at := strings.LastIndexByte(addr.Address, '@'); at >= 0 {
			domain = addr.Address[at+1:]
		}
	}
	return "<" + hex.EncodeToString(b) + ".share-checkin@" + domain + ">"
}

// format renders the message: plain UTF-8 text, nothing else. The From and
// To headers are written from the parsed addresses, never copied as given,
// so nothing in them can add a header line.
func (m Message) format(from, to *mail.Address, now time.Time) ([]byte, error) {
	for _, v := range []string{m.Subject, m.MessageID} {
		if strings.ContainsAny(v, "\r\n") {
			return nil, errors.New("mailer: line breaks are not allowed in headers")
		}
	}
	var b strings.Builder
	b.WriteString("From: " + from.String() + "\r\n")
	b.WriteString("To: " + to.String() + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", m.Subject) + "\r\n")
	b.WriteString("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: " + m.MessageID + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("\r\n")
	// Line endings become CRLF. (net/smtp's data writer handles SMTP's
	// leading-dot escaping itself.)
	for line := range strings.SplitSeq(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n") {
		b.WriteString(line + "\r\n")
	}
	return []byte(b.String()), nil
}

// Send sends one message.
func Send(s Settings, password string, m Message) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if strings.ContainsAny(m.To, "\r\n") {
		return errors.New("mailer: line breaks are not allowed in headers")
	}
	to, err := mail.ParseAddress(m.To)
	if err != nil {
		return fmt.Errorf("mailer: bad recipient %q: %w", m.To, err)
	}
	from, _ := mail.ParseAddress(s.From)
	data, err := m.format(from, to, time.Now())
	if err != nil {
		return err
	}

	host, _, _ := net.SplitHostPort(s.SMTP)
	dialer := &net.Dialer{Timeout: timeout}
	// The whole exchange has a deadline, so a server that accepts the
	// connection and then says nothing can't make this hang.
	deadline := time.Now().Add(3 * timeout)
	var c *smtp.Client
	if s.SMTPImplicitTLS {
		conn, err := tls.DialWithDialer(dialer, "tcp", s.SMTP, s.tlsConfig(s.SMTP))
		if err != nil {
			return fmt.Errorf("mailer: connecting to %s: %w", s.SMTP, err)
		}
		conn.SetDeadline(deadline)
		if c, err = smtp.NewClient(conn, host); err != nil {
			conn.Close()
			return fmt.Errorf("mailer: talking to %s: %w", s.SMTP, err)
		}
	} else {
		conn, err := dialer.Dial("tcp", s.SMTP)
		if err != nil {
			return fmt.Errorf("mailer: connecting to %s: %w", s.SMTP, err)
		}
		conn.SetDeadline(deadline) // also covers the TLS connection layered on it
		if c, err = smtp.NewClient(conn, host); err != nil {
			conn.Close()
			return err
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			c.Close()
			return fmt.Errorf("mailer: %s does not offer STARTTLS; refusing to send without encryption", s.SMTP)
		}
		if err := c.StartTLS(s.tlsConfig(s.SMTP)); err != nil {
			c.Close()
			return fmt.Errorf("mailer: starting TLS with %s: %w", s.SMTP, err)
		}
	}
	defer c.Close()
	if err := c.Auth(smtp.PlainAuth("", s.user(), password, host)); err != nil {
		return fmt.Errorf("mailer: signing in to %s: %w", s.SMTP, err)
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to.Address); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server accepted the message when the data was closed. Saying
	// goodbye is a courtesy: if it fails, the message was still sent.
	c.Quit()
	return nil
}
