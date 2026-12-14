package ledger

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Calendar returns an iCalendar (RFC 5545) file with one all-day event per
// holder on the date their next check-in is due, so any calendar app can
// remind the owner. Check-ins already due are placed on today's date.
func (l *Ledger) Calendar(now time.Time) string {
	var b strings.Builder
	line := func(s string) {
		b.WriteString(fold(s))
		b.WriteString("\r\n")
	}
	line("BEGIN:VCALENDAR")
	line("VERSION:2.0")
	line("PRODID:-//share-checkin//proof of concept//EN")
	line("CALSCALE:GREGORIAN")
	stamp := now.UTC().Format("20060102T150405Z")
	for _, st := range l.Status(now).Holders {
		due := st.NextDue
		if due.Before(now) {
			due = now
		}
		line("BEGIN:VEVENT")
		line(fmt.Sprintf("UID:%s-%d-%d@share-checkin", l.SetID, l.Epoch, st.Index))
		line("DTSTAMP:" + stamp)
		// All-day dates are "floating": they mean the owner's own calendar
		// day, so use local time, as status does.
		line("DTSTART;VALUE=DATE:" + due.Local().Format("20060102"))
		line("SUMMARY:" + escapeText("Share check-in: "+st.Label))
		line("DESCRIPTION:" + escapeText(fmt.Sprintf(
			"Set %s, share %d. Run: share-checkin challenge -ledger <your ledger> -holder %d",
			l.SetLabel(), st.Index, st.Index)))
		line("END:VEVENT")
	}
	line("END:VCALENDAR")
	return b.String()
}

// escapeText escapes an iCalendar TEXT value.
func escapeText(s string) string {
	return strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\n", `\n`, "\r", "").Replace(s)
}

// fold splits a content line into pieces of at most 75 bytes, each
// continuation starting with a space, without splitting a UTF-8 character.
func fold(s string) string {
	const limit = 75
	if len(s) <= limit {
		return s
	}
	var b strings.Builder
	width := limit
	for len(s) > width {
		cut := width
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		b.WriteString(s[:cut])
		b.WriteString("\r\n ")
		s = s[cut:]
		width = limit - 1 // the leading space counts
	}
	b.WriteString(s)
	return b.String()
}
