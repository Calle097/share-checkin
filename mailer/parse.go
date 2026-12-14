package mailer

import (
	"encoding/base64"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"regexp"
	"strings"
)

// ExtractCode finds the check-in code in a reply. It ignores the quoted
// original message (lines starting with ">" and everything after a line
// such as "On ... wrote:" or "-----Original Message-----"), then looks for
// numbers of exactly six digits, written as 123456, 123 456 or 123-456.
//
// It succeeds only if exactly one such code is found. Anything else is left
// to a person, so a check-in attempt is never spent on a guess. (The
// check-in email itself contains no six-digit numbers, so a quoted copy of
// it can't produce a false match either.)
func ExtractCode(text string) (string, bool) {
	var kept []string
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if isQuoteStart(t) {
			break
		}
		if strings.HasPrefix(t, ">") {
			continue
		}
		kept = append(kept, line)
	}
	codes := map[string]bool{}
	for _, tok := range numberRE.FindAllString(strings.Join(kept, "\n"), -1) {
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, tok)
		if len(digits) == 6 {
			codes[digits] = true
		}
	}
	if len(codes) != 1 {
		return "", false
	}
	for c := range codes {
		return c, true
	}
	return "", false
}

// numberRE matches a run of digit groups joined by single spaces, dots or
// dashes, so "999-736-1416" is one 10-digit number, not a 6-digit code.
var numberRE = regexp.MustCompile(`\d+(?:[ .\-]\d+)*`)

func isQuoteStart(t string) bool {
	switch {
	case strings.HasSuffix(t, "wrote:"):
		return true
	case strings.HasPrefix(t, "-----Original Message"), strings.HasPrefix(t, "-------- Original Message"):
		return true
	case strings.HasPrefix(t, "________________"): // Outlook's separator
		return true
	case strings.HasPrefix(t, "From: "):
		return true
	}
	return false
}

// extractText returns a message part's text: the text/plain part if there
// is one, otherwise the text/html part with its tags removed.
func extractText(contentType, encoding string, body io.Reader, depth int) string {
	if contentType == "" {
		contentType = "text/plain"
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	switch {
	case strings.HasPrefix(mediaType, "multipart/") && depth < 5:
		mr := multipart.NewReader(body, params["boundary"])
		var plain, htmlText string
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			ct := p.Header.Get("Content-Type")
			t := extractText(ct, p.Header.Get("Content-Transfer-Encoding"), p, depth+1)
			if strings.HasPrefix(strings.ToLower(ct), "text/html") {
				if htmlText == "" {
					htmlText = t
				}
			} else if plain == "" {
				plain = t
			}
		}
		if plain != "" {
			return plain
		}
		return htmlText
	case mediaType == "text/plain":
		return readDecoded(encoding, body)
	case mediaType == "text/html":
		return stripTags(readDecoded(encoding, body))
	}
	return ""
}

func readDecoded(encoding string, body io.Reader) string {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "quoted-printable":
		body = quotedprintable.NewReader(body)
	case "base64":
		body = base64.NewDecoder(base64.StdEncoding, body)
	}
	b, _ := io.ReadAll(io.LimitReader(body, maxLiteral))
	return string(b)
}

// stripTags turns simple HTML into text, keeping line breaks.
func stripTags(s string) string {
	s = breakRE.ReplaceAllString(s, "\n")
	var b strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '<':
			in = true
		case r == '>':
			in = false
		case !in:
			b.WriteRune(r)
		}
	}
	return html.UnescapeString(b.String())
}

var breakRE = regexp.MustCompile(`(?i)<br\s*/?>|</p>|</div>`)

// decodeHeader decodes RFC 2047 encoded words in a header value.
func decodeHeader(s string) string {
	if d, err := new(mime.WordDecoder).DecodeHeader(s); err == nil {
		return d
	}
	return s
}
