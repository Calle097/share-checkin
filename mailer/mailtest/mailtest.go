// Package mailtest provides fake SMTP and IMAP servers for tests: just
// enough of each protocol for package mailer, over TLS with a throwaway
// certificate. They are not real mail servers, and they run only inside
// tests, on 127.0.0.1.
package mailtest

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TLS holds a throwaway server certificate for 127.0.0.1 and the pool that
// trusts it.
type TLS struct {
	Config *tls.Config
	Roots  *x509.CertPool
}

// NewTLS makes a self-signed certificate for 127.0.0.1, valid for an hour.
func NewTLS(t testing.TB) TLS {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mailtest"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return TLS{
		Config: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		Roots:  pool,
	}
}

func listen(t testing.TB) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// SMTPMode chooses how a fake SMTP server uses TLS.
type SMTPMode int

const (
	StartTLS    SMTPMode = iota // plain connection, upgraded with STARTTLS
	ImplicitTLS                 // TLS from the start
	NoTLS                       // never offers TLS (a client must refuse it)
)

// SMTP is a fake SMTP server that accepts mail after AUTH PLAIN.
type SMTP struct {
	Addr       string
	mu         sync.Mutex
	messages   [][]byte
	dropOnQuit bool
}

// SetDropOnQuit makes the server hang up on QUIT instead of answering, as
// some servers do after accepting a message.
func (s *SMTP) SetDropOnQuit(drop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropOnQuit = drop
}

// StartSMTP starts a fake SMTP server accepting the given credentials.
func StartSMTP(t testing.TB, tl TLS, user, pass string, mode SMTPMode) *SMTP {
	t.Helper()
	l := listen(t)
	s := &SMTP{Addr: l.Addr().String()}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, tl, user, pass, mode)
		}
	}()
	return s
}

// Messages returns the messages received so far, as sent.
func (s *SMTP) Messages() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.messages...)
}

func (s *SMTP) serve(conn net.Conn, tl TLS, user, pass string, mode SMTPMode) {
	defer func() { conn.Close() }()
	conn.SetDeadline(time.Now().Add(time.Minute))
	tlsOn := false
	if mode == ImplicitTLS {
		conn = tls.Server(conn, tl.Config)
		tlsOn = true
	}
	r := bufio.NewReader(conn)
	write := func(lines ...string) { io.WriteString(conn, strings.Join(lines, "\r\n")+"\r\n") }
	write("220 mailtest ESMTP")
	authed := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			lines := []string{"250-mailtest"}
			if mode == StartTLS && !tlsOn {
				lines = append(lines, "250-STARTTLS")
			}
			if tlsOn || mode == NoTLS {
				lines = append(lines, "250-AUTH PLAIN")
			}
			write(append(lines, "250 8BITMIME")...)
		case "STARTTLS":
			if mode != StartTLS || tlsOn {
				write("502 not available")
				continue
			}
			write("220 go ahead")
			tc := tls.Server(conn, tl.Config)
			if tc.Handshake() != nil {
				return
			}
			conn, r, tlsOn = tc, bufio.NewReader(tc), true
		case "AUTH":
			mech, resp, _ := strings.Cut(arg, " ")
			raw, _ := base64.StdEncoding.DecodeString(resp)
			parts := strings.Split(string(raw), "\x00")
			if strings.EqualFold(mech, "PLAIN") && len(parts) == 3 && parts[1] == user && parts[2] == pass {
				authed = true
				write("235 2.7.0 accepted")
			} else {
				write("535 5.7.8 wrong user name or password")
			}
		case "MAIL":
			if !authed {
				write("530 5.7.0 sign in first")
				continue
			}
			write("250 ok")
		case "RCPT":
			write("250 ok")
		case "DATA":
			write("354 go ahead")
			var msg []string
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				l = strings.TrimRight(l, "\r\n")
				if l == "." {
					break
				}
				msg = append(msg, strings.TrimPrefix(l, ".")) // undo dot-stuffing
			}
			s.mu.Lock()
			s.messages = append(s.messages, []byte(strings.Join(msg, "\r\n")+"\r\n"))
			s.mu.Unlock()
			write("250 queued")
		case "QUIT":
			s.mu.Lock()
			drop := s.dropOnQuit
			s.mu.Unlock()
			if !drop {
				write("221 bye")
			}
			return
		default:
			write("500 unknown command")
		}
	}
}

// IMAP is a fake IMAP server with one inbox. It refuses every command that
// would change the mailbox, and records whether one was tried.
type IMAP struct {
	Addr     string
	mu       sync.Mutex
	messages [][]byte
	changed  bool
}

// StartIMAP starts a fake IMAP server (TLS from the start) accepting the
// given credentials.
func StartIMAP(t testing.TB, tl TLS, user, pass string) *IMAP {
	t.Helper()
	l := listen(t)
	m := &IMAP{Addr: l.Addr().String()}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go m.serve(tls.Server(conn, tl.Config), user, pass)
		}
	}()
	return m
}

// Add puts a raw message into the inbox.
func (m *IMAP) Add(raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = append(m.messages, raw)
}

// TriedToChange reports whether a client tried to open the inbox for
// writing or to change a message.
func (m *IMAP) TriedToChange() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

func (m *IMAP) serve(conn net.Conn, user, pass string) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	r := bufio.NewReader(conn)
	write := func(s string) { io.WriteString(conn, s+"\r\n") }
	write("* OK mailtest IMAP ready")
	authed := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		tag, rest, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		up := strings.ToUpper(rest)
		switch {
		case strings.HasPrefix(up, "LOGIN "):
			args := quoted(rest)
			if len(args) == 2 && args[0] == user && args[1] == pass {
				authed = true
				write(tag + " OK signed in")
			} else {
				write(tag + " NO [AUTHENTICATIONFAILED] wrong user name or password")
			}
		case strings.HasPrefix(up, "LOGOUT"):
			write("* BYE")
			write(tag + " OK bye")
			return
		case !authed:
			write(tag + " NO sign in first")
		case strings.HasPrefix(up, "EXAMINE "):
			m.mu.Lock()
			n := len(m.messages)
			m.mu.Unlock()
			write("* FLAGS (\\Seen)")
			write(fmt.Sprintf("* %d EXISTS", n))
			write(tag + " OK [READ-ONLY] examined")
		case strings.HasPrefix(up, "SELECT "), strings.Contains(up, "STORE "), strings.HasPrefix(up, "EXPUNGE"),
			strings.HasPrefix(up, "APPEND "), strings.Contains(up, "COPY "), strings.Contains(up, "MOVE "):
			m.mu.Lock()
			m.changed = true
			m.mu.Unlock()
			write(tag + " NO this fake mailbox is read-only")
		case strings.HasPrefix(up, "UID SEARCH "):
			want := quoted(rest)
			var uids []string
			m.mu.Lock()
			for i, msg := range m.messages {
				all := true
				for _, w := range want {
					if !strings.Contains(strings.ToLower(string(msg)), strings.ToLower(w)) {
						all = false
					}
				}
				if all {
					uids = append(uids, strconv.Itoa(i+1))
				}
			}
			m.mu.Unlock()
			write(strings.TrimRight("* SEARCH "+strings.Join(uids, " "), " "))
			write(tag + " OK searched")
		case strings.HasPrefix(up, "UID FETCH "):
			fields := strings.Fields(rest)
			uid, _ := strconv.Atoi(fields[2])
			m.mu.Lock()
			var msg []byte
			if uid >= 1 && uid <= len(m.messages) {
				msg = m.messages[uid-1]
			}
			m.mu.Unlock()
			if msg != nil && strings.Contains(up, "(INTERNALDATE)") {
				// As if delivered when it was written: the Date header, so
				// tests don't depend on the real clock.
				received := time.Now()
				if parsed, err := mail.ReadMessage(bytes.NewReader(msg)); err == nil {
					if d, err := parsed.Header.Date(); err == nil {
						received = d
					}
				}
				write(fmt.Sprintf(`* %d FETCH (UID %d INTERNALDATE "%s")`, uid, uid, received.Format("_2-Jan-2006 15:04:05 -0700")))
				msg = nil
			}
			if msg != nil {
				section := "BODY[]"
				if strings.Contains(up, "[HEADER]") {
					section = "BODY[HEADER]"
					if i := bytes.Index(msg, []byte("\r\n\r\n")); i >= 0 {
						msg = msg[:i+4]
					}
				}
				write(fmt.Sprintf("* %d FETCH (UID %d %s {%d}", uid, uid, section, len(msg)))
				conn.Write(msg)
				write(")")
			}
			write(tag + " OK fetched")
		default:
			write(tag + " BAD unknown command")
		}
	}
}

// quoted returns the IMAP quoted strings in s.
func quoted(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			continue
		}
		var b strings.Builder
		for i++; i < len(s) && s[i] != '"'; i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
			}
			b.WriteByte(s[i])
		}
		out = append(out, b.String())
	}
	return out
}
