package mailer

import (
	"encoding/base64"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ExtractCode finds the check-in code in a reply. It ignores the quoted
// original message (lines starting with ">", and everything after a line
// such as "On ... wrote:", "-----Original Message-----" or a "From:" header
// in several languages). Then it looks for numbers written exactly as the
// page shows them, 123456, 123 456 or 123-456, with no letter, digit or
// symbol such as # / : attached on either side. So "AB12-3456", dates such
// as 14.12.26 or 2026 12:00, and colours such as #000000 never count.
// Numbers listed in exclude (digits only) never count either; the caller
// passes the six-digit numbers of the email it sent.
//
// It succeeds only if exactly one such code is found. Anything else is left
// to a person, so a check-in attempt is never spent on a guess.
func ExtractCode(text string, exclude ...string) (string, bool) {
	codes := map[string]bool{}
	for _, c := range Candidates(unquoted(text)) {
		if !slices.Contains(exclude, c) {
			codes[c] = true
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

// Candidates returns every number in text that has the shape of a check-in
// code, as six digits.
func Candidates(text string) []string {
	var out []string
	for _, loc := range numberRE.FindAllStringIndex(text, -1) {
		tok := text[loc[0]:loc[1]]
		if !codeShape(tok) {
			continue
		}
		before, _ := utf8.DecodeLastRuneInString(text[:loc[0]])
		after, _ := utf8.DecodeRuneInString(text[loc[1]:])
		if attached(before) || attached(after) {
			continue
		}
		out = append(out, strings.NewReplacer(" ", "", "-", "").Replace(tok))
	}
	return out
}

// numberRE matches a run of digit groups joined by single spaces, dots or
// dashes, so "999-736-1416" is one 10-digit number, not a 6-digit code.
var numberRE = regexp.MustCompile(`\d+(?:[ .\-]\d+)*`)

// codeShape accepts 123456, 123 456 and 123-456, and nothing else.
func codeShape(s string) bool {
	digits := func(s string) bool {
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	if len(s) == 6 {
		return digits(s)
	}
	return len(s) == 7 && (s[3] == ' ' || s[3] == '-') && digits(s[:3]) && digits(s[4:])
}

// attached reports whether a character next to a number makes it part of
// something else: a word, a reference, a time, a colour or an amount.
func attached(r rune) bool {
	if r == utf8.RuneError {
		return false // start or end of the text
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(`#/\:+@_=%$€£`, r)
}

// unquoted drops quoted text: lines starting with ">", and everything from
// the first line that starts a quoted original.
func unquoted(text string) string {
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
	return strings.Join(kept, "\n")
}

// quoteIntro matches the line many mail programs put before a quoted
// original, in several languages ("... wrote:", "... schrieb:", ...).
var quoteIntro = regexp.MustCompile(`(?i)(wrote|schrieb|skrev|kirjoitti|écrit|escribió|escreveu|scritto|schreef|napisał|написал|が書きました)\s*:?\s*$`)

// separator matches lines such as "-----Original Message-----" or
// "-----Ursprungligt meddelande-----", and long underscores.
var separator = regexp.MustCompile(`^(-{3,}.*-{3,}|_{8,})$`)

// headerStart matches the first header line of a quoted original, as
// Outlook and others write it ("From:", "Von:", "Från:", "De :", ...).
var headerStart = regexp.MustCompile(`(?i)^(from|von|från|fra|de|da|van|od|lähettäjä|差出人)\s*:`)

func isQuoteStart(t string) bool {
	return quoteIntro.MatchString(t) || separator.MatchString(t) || headerStart.MatchString(t)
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
	b, _ := io.ReadAll(io.LimitReader(body, int64(maxLiteral)))
	return string(b)
}

// stripTags turns simple HTML into text, keeping line breaks. The contents
// of <head>, <style> and <script> are dropped, so that something like
// color:#000000 can't look like a code.
func stripTags(s string) string {
	for _, re := range hiddenRE {
		s = re.ReplaceAllString(s, "")
	}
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

var hiddenRE = []*regexp.Regexp{
	regexp.MustCompile(`(?is)<head\b.*?</head\s*>`),
	regexp.MustCompile(`(?is)<style\b.*?</style\s*>`),
	regexp.MustCompile(`(?is)<script\b.*?</script\s*>`),
}

// decodeHeader decodes RFC 2047 encoded words in a header value.
func decodeHeader(s string) string {
	if d, err := new(mime.WordDecoder).DecodeHeader(s); err == nil {
		return d
	}
	return s
}
