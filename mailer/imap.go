package mailer

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Reply is a message read from the mailbox.
type Reply struct {
	UID         uint32
	MessageID   string
	From        string // the sender's address, lower-case
	InReplyTo   string
	References  string
	Subject     string
	Date        time.Time // the Date header, which the sender chooses
	Received    time.Time // when the mail server received it (INTERNALDATE); zero if unknown
	AuthResults string    // the receiving server's Authentication-Results header
	Text        string    // the plain-text body, decoded
	TooLarge    bool      // the message was too large to read: only its header was read, so Text is empty
}

// FailsAuth reports whether the receiving server found the sender's domain
// failing DMARC, which means the From address is probably forged.
func (r Reply) FailsAuth() bool {
	return strings.Contains(strings.ToLower(r.AuthResults), "dmarc=fail")
}

// When is when the message arrived: the server's receive time if known,
// else its Date header.
func (r Reply) When() time.Time {
	if !r.Received.IsZero() {
		return r.Received
	}
	return r.Date
}

// Refers reports whether the reply refers to the message with this ID.
func (r Reply) Refers(messageID string) bool {
	return messageID != "" && (strings.Contains(r.InReplyTo, messageID) || strings.Contains(r.References, messageID))
}

// maxLiteral is the largest message read; larger ones are skipped. Tests
// lower it.
var maxLiteral = 25 << 20

const (
	maxLine     = 1 << 20 // the longest response line accepted
	maxLiterals = 64      // the most literals accepted in one response
	maxFetch    = 200     // the most messages fetched in one run
)

// FetchReplies signs in over IMAP, opens the inbox read-only (EXAMINE, so
// nothing is marked as read or changed), and returns the messages received
// since the given day whose subject contains subjectTag.
func FetchReplies(s Settings, password string, since time.Time, subjectTag string) ([]Reply, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	c, err := dialIMAP(s)
	if err != nil {
		return nil, err
	}
	defer c.conn.Close()

	if _, err := c.command("LOGIN " + quote(s.user()) + " " + quote(password)); err != nil {
		return nil, fmt.Errorf("mailer: signing in to %s: %w", s.IMAP, err)
	}
	if _, err := c.command("EXAMINE INBOX"); err != nil {
		return nil, err
	}
	res, err := c.command("UID SEARCH SINCE " + since.Format("2-Jan-2006") + " SUBJECT " + quote(subjectTag))
	if err != nil {
		return nil, err
	}
	var uids []uint32
	for _, r := range res {
		if rest, ok := strings.CutPrefix(r.line, "* SEARCH"); ok {
			for f := range strings.FieldsSeq(rest) {
				if n, err := strconv.ParseUint(f, 10, 32); err == nil {
					uids = append(uids, uint32(n))
				}
			}
		}
	}
	if len(uids) > maxFetch {
		uids = uids[len(uids)-maxFetch:] // the most recent
	}

	var replies []Reply
	for _, uid := range uids {
		res, err := c.command(fmt.Sprintf("UID FETCH %d (BODY.PEEK[])", uid))
		if err != nil {
			return nil, err
		}
		for _, r := range res {
			if len(r.literals) == 0 || !strings.Contains(r.line, "FETCH") {
				continue
			}
			var reply Reply
			if r.literals[0] == nil { // over the size limit: read only its header
				reply = c.headerOnly(uid)
			} else if reply, err = parseReply(r.literals[0]); err != nil {
				break // not a readable message; skip it
			}
			reply.UID = uid
			reply.Received = c.internalDate(uid)
			replies = append(replies, reply)
			break
		}
	}
	c.command("LOGOUT") // best effort
	return replies, nil
}

// headerOnly reads just the header of a message too large to read whole,
// so the caller can still tell whom it is from and what it answers. If even
// that fails, only the UID is set.
func (c *imapConn) headerOnly(uid uint32) Reply {
	reply := Reply{UID: uid, TooLarge: true}
	res, err := c.command(fmt.Sprintf("UID FETCH %d (BODY.PEEK[HEADER])", uid))
	if err != nil {
		return reply
	}
	for _, r := range res {
		if len(r.literals) == 0 || r.literals[0] == nil || !strings.Contains(r.line, "FETCH") {
			continue
		}
		if h, err := parseReply(r.literals[0]); err == nil {
			h.UID, h.TooLarge, h.Text = uid, true, ""
			return h
		}
	}
	return reply
}

var internalDateRE = regexp.MustCompile(`INTERNALDATE "([^"]+)"`)

// internalDate asks the server when it received a message. Unlike the Date
// header, the sender doesn't choose it. It returns the zero time if the
// server doesn't say.
func (c *imapConn) internalDate(uid uint32) time.Time {
	res, err := c.command(fmt.Sprintf("UID FETCH %d (INTERNALDATE)", uid))
	if err != nil {
		return time.Time{}
	}
	for _, r := range res {
		if m := internalDateRE.FindStringSubmatch(r.line); m != nil {
			// RFC 3501 date-time: "14-Dec-2026 09:00:00 +0000", day maybe space-padded.
			if t, err := time.Parse("_2-Jan-2006 15:04:05 -0700", strings.TrimSpace(m[1])); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

type imapConn struct {
	conn net.Conn
	r    *bufio.Reader
	tag  int
}

type imapResponse struct {
	line     string
	literals [][]byte
}

func dialIMAP(s Settings) (*imapConn, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", s.IMAP, s.tlsConfig(s.IMAP))
	if err != nil {
		return nil, fmt.Errorf("mailer: connecting to %s: %w", s.IMAP, err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Minute))
	c := &imapConn{conn: conn, r: bufio.NewReader(conn)}
	greeting, _, err := c.readResponse()
	if err != nil {
		conn.Close()
		return nil, err
	}
	if !strings.HasPrefix(greeting, "* OK") {
		conn.Close()
		return nil, fmt.Errorf("mailer: unexpected IMAP greeting %q", greeting)
	}
	return c, nil
}

// command sends a tagged command and returns the untagged responses that
// came before its tagged completion. A NO or BAD completion is an error.
func (c *imapConn) command(cmd string) ([]imapResponse, error) {
	c.tag++
	tag := "a" + strconv.Itoa(c.tag)
	if _, err := io.WriteString(c.conn, tag+" "+cmd+"\r\n"); err != nil {
		return nil, err
	}
	verb, _, _ := strings.Cut(cmd, " ")
	var out []imapResponse
	for {
		line, lits, err := c.readResponse()
		if err != nil {
			return nil, err
		}
		if rest, ok := strings.CutPrefix(line, tag+" "); ok {
			if !strings.HasPrefix(rest, "OK") {
				return nil, fmt.Errorf("IMAP %s failed: %s", verb, rest)
			}
			return out, nil
		}
		if strings.HasPrefix(line, "+") {
			return nil, fmt.Errorf("mailer: unexpected IMAP continuation after %s", verb)
		}
		out = append(out, imapResponse{line, lits})
	}
}

// readResponse reads one response line, with any literals ({n} followed by
// n bytes) embedded in it. A literal over the size limit is read and
// discarded, and appears as nil, so one huge message can't stop the rest
// from being read. Lines and the number of literals are capped too.
func (c *imapConn) readResponse() (string, [][]byte, error) {
	var sb strings.Builder
	var lits [][]byte
	for {
		line, err := c.readLine()
		if err != nil {
			return "", nil, err
		}
		if sb.Len()+len(line) > maxLine {
			return "", nil, errors.New("mailer: IMAP response too long")
		}
		sb.WriteString(line)
		n, ok := literalSize(line)
		if !ok {
			return sb.String(), lits, nil
		}
		if len(lits) >= maxLiterals {
			return "", nil, errors.New("mailer: IMAP response has too many parts")
		}
		if n > maxLiteral {
			if _, err := io.CopyN(io.Discard, c.r, int64(n)); err != nil {
				return "", nil, fmt.Errorf("mailer: reading from the IMAP server: %w", err)
			}
			lits = append(lits, nil)
			continue
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(c.r, buf); err != nil {
			return "", nil, fmt.Errorf("mailer: reading from the IMAP server: %w", err)
		}
		lits = append(lits, buf)
	}
}

// readLine reads one line (without its line ending), refusing lines longer
// than maxLine.
func (c *imapConn) readLine() (string, error) {
	var b []byte
	for {
		chunk, err := c.r.ReadSlice('\n')
		b = append(b, chunk...)
		if len(b) > maxLine {
			return "", errors.New("mailer: IMAP response line too long")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("mailer: reading from the IMAP server: %w", err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

// literalSize recognises a line ending in an IMAP literal marker, {n} or {n+}.
func literalSize(line string) (int, bool) {
	if !strings.HasSuffix(line, "}") {
		return 0, false
	}
	i := strings.LastIndexByte(line, '{')
	if i < 0 {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSuffix(line[i+1:len(line)-1], "+"))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// quote makes an IMAP quoted string.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// parseReply reads the headers and plain-text body of a raw message.
func parseReply(raw []byte) (Reply, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return Reply{}, err
	}
	r := Reply{
		MessageID:   strings.TrimSpace(m.Header.Get("Message-ID")),
		InReplyTo:   m.Header.Get("In-Reply-To"),
		References:  m.Header.Get("References"),
		Subject:     decodeHeader(m.Header.Get("Subject")),
		AuthResults: strings.Join(m.Header["Authentication-Results"], "; "),
	}
	if from, err := mail.ParseAddress(m.Header.Get("From")); err == nil {
		r.From = strings.ToLower(from.Address)
	}
	r.Date, _ = m.Header.Date()
	r.Text = extractText(m.Header.Get("Content-Type"), m.Header.Get("Content-Transfer-Encoding"), m.Body, 0)
	return r, nil
}
