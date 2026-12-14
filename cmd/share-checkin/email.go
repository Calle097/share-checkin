package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"os"
	"sort"
	"strings"
	"time"

	"share-checkin/checkin"
	"share-checkin/ledger"
	"share-checkin/mailer"
)

// mailPasswordEnv names the environment variable that holds the mail
// account's password. It is read at run time and never stored.
const mailPasswordEnv = "SHARE_CHECKIN_MAIL_PASSWORD"

// mailRoots replaces the system's certificate authorities for mail. Only
// tests set it, to trust their fake servers.
var mailRoots *x509.CertPool

func mailSettings(l *ledger.Ledger) (mailer.Settings, error) {
	if l.Mail == nil {
		return mailer.Settings{}, errors.New("no mail settings yet: run email-setup first")
	}
	m := l.Mail
	return mailer.Settings{From: m.From, Username: m.Username, SMTP: m.SMTP, IMAP: m.IMAP,
		SMTPImplicitTLS: m.SMTPImplicitTLS, RootCAs: mailRoots}, nil
}

func mailPassword() (string, error) {
	p := os.Getenv(mailPasswordEnv)
	if p == "" {
		return "", fmt.Errorf("set %s to your mail account's app password (it is never stored)", mailPasswordEnv)
	}
	return p, nil
}

// subjectTag is in every check-in email's subject, and in replies to it.
func subjectTag(l *ledger.Ledger) string { return fmt.Sprintf("[%s v%d", l.SetLabel(), l.Epoch) }

func emailSubject(l *ledger.Ledger, h *ledger.Holder) string {
	return fmt.Sprintf("Share check-in %s #%d]", subjectTag(l), h.Index)
}

// emailBody is the check-in email. It has no links and no attachments, and
// it contains no six-digit number, so a quoted copy in a reply can't be
// mistaken for the holder's code.
func emailBody(l *ledger.Ledger, h *ledger.Holder, challenge string) string {
	return fmt.Sprintf(`Hi,

It's time for our share check-in (set %s, version %d).

1. Open your share page: share-%d.html, the one I gave you in person.
2. Type in this number: %s
3. Reply to this email with only the code the page shows.

Never send the page or the share itself. A check-in never asks for
anything else, and never comes with a link or a file. This one has neither.
`, l.SetLabel(), l.Epoch, h.Index, checkin.FormatChallenge(challenge))
}

func cmdEmailSetup(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("email-setup", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	keyPath := keyFlag(fs)
	from := fs.String("from", "", `your address, such as "Your Name <you@example.com>" (required)`)
	smtpAddr := fs.String("smtp", "", "outgoing server as host:port, such as smtp.example.com:587 (required)")
	imapAddr := fs.String("imap", "", "incoming server as host:port, such as imap.example.com:993 (required)")
	user := fs.String("user", "", "sign-in name, if it isn't your address")
	smtpTLS := fs.String("smtp-tls", "auto", `how the outgoing server starts TLS: "starttls", "tls" (from the start), or "auto" (tls on port 465, else starttls)`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	for name, v := range map[string]string{"ledger": *ledgerPath, "from": *from, "smtp": *smtpAddr, "imap": *imapAddr} {
		if err := requireFlag(fs, name, v); err != nil {
			return err
		}
	}
	var implicit bool
	switch strings.ToLower(*smtpTLS) {
	case "auto":
		_, port, _ := net.SplitHostPort(*smtpAddr)
		implicit = port == "465"
	case "starttls":
	case "tls":
		implicit = true
	default:
		return fmt.Errorf(`-smtp-tls must be "auto", "starttls" or "tls", not %q`, *smtpTLS)
	}
	l, err := loadLedger(*ledgerPath, *keyPath)
	if err != nil {
		return err
	}
	s := mailer.Settings{From: *from, Username: *user, SMTP: *smtpAddr, IMAP: *imapAddr, SMTPImplicitTLS: implicit}
	if err := s.Validate(); err != nil {
		return err
	}
	l.Mail = &ledger.MailSettings{From: s.From, Username: s.Username, SMTP: s.SMTP, IMAP: s.IMAP, SMTPImplicitTLS: s.SMTPImplicitTLS}
	if err := l.Save(*ledgerPath); err != nil {
		return err
	}
	fmt.Fprintln(stdout, banner)
	tlsMode := "STARTTLS"
	if s.SMTPImplicitTLS {
		tlsMode = "TLS from the start"
	}
	fmt.Fprintf(stdout, "\nSaved mail settings in the ledger: from %s, sending via %s (%s), reading via %s.\n",
		s.From, s.SMTP, tlsMode, s.IMAP)
	fmt.Fprintf(stdout, `
The password is never stored. Before email-send or email-check, put it in the
%s environment variable. Use an "app password" from your mail
provider, not your main password. Providers that only allow OAuth sign-in
(such as Outlook.com) don't work with this proof of concept.
`, mailPasswordEnv)
	return nil
}

func cmdHolderEmail(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("holder-email", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	keyPath := keyFlag(fs)
	holder := fs.Int("holder", 0, "holder number (required)")
	email := fs.String("email", "", "the holder's email address (empty to remove it)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	l, h, err := loadLedgerAndHolder(fs, *ledgerPath, *keyPath, *holder)
	if err != nil {
		return err
	}
	h.Email = ""
	if *email != "" {
		addr, err := mail.ParseAddress(*email)
		if err != nil {
			return fmt.Errorf("%q is not an email address", *email)
		}
		h.Email = strings.ToLower(addr.Address)
	}
	if err := l.Save(*ledgerPath); err != nil {
		return err
	}
	if h.Email == "" {
		fmt.Fprintf(stdout, "Removed %s's email address.\n", h.Label)
	} else {
		fmt.Fprintf(stdout, "%s's check-ins will be emailed to %s.\n", h.Label, h.Email)
	}
	return nil
}

func cmdEmailSend(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("email-send", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	keyPath := keyFlag(fs)
	only := fs.String("holders", "", "send to these holder numbers (default: everyone due a check-in)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "ledger", *ledgerPath); err != nil {
		return err
	}
	l, err := loadLedger(*ledgerPath, *keyPath)
	if err != nil {
		return err
	}
	s, err := mailSettings(l)
	if err != nil {
		return err
	}
	pass, err := mailPassword()
	if err != nil {
		return err
	}

	// Who gets a check-in: those named, or everyone not currently fine who
	// isn't already in the middle of one (emailed or in person).
	var targets []*ledger.Holder
	var notes []string
	if *only != "" {
		if targets, err = holderList(l, *only); err != nil {
			return err
		}
		for _, h := range targets {
			if h.Email == "" {
				return fmt.Errorf("%s has no email address; set one with holder-email", h.Label)
			}
		}
	} else {
		report := l.Status(now())
		for i, st := range report.Holders {
			h := l.Holders[i]
			switch {
			case st.State == ledger.StateOK:
			case h.Email == "":
				notes = append(notes, fmt.Sprintf("%s is due but has no email address (holder-email sets one).", h.Label))
			case st.Pending && st.Emailed:
				notes = append(notes, fmt.Sprintf("%s already has an emailed check-in waiting for a reply.", h.Label))
			case st.Pending:
				notes = append(notes, fmt.Sprintf("%s has an open in-person check-in; finish it with verify, or name them with -holders to email a new one.", h.Label))
			default:
				targets = append(targets, h)
			}
		}
	}

	fmt.Fprintln(stdout, banner)
	sent := 0
	for _, h := range targets {
		// The challenge replaces any open one only once the email is sent,
		// so a failed send leaves the holder's current check-in as it was.
		c, err := l.PrepareChallenge(h.Index)
		if err != nil {
			return err
		}
		msg := mailer.Message{To: h.Email, Subject: emailSubject(l, h), Body: emailBody(l, h, c), MessageID: mailer.NewMessageID(s.From)}
		if err := mailer.Send(s, pass, msg); err != nil {
			fmt.Fprintf(stdout, "Could not email %s (%s): %v\n", h.Label, h.Email, err)
			continue
		}
		if err := l.OpenChallenge(h.Index, c, now()); err != nil {
			return err
		}
		if err := l.MarkEmailed(h.Index, msg.MessageID, now()); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Emailed a check-in to %s (%s).\n", h.Label, h.Email)
		sent++
		// Save after every holder, so what was sent is never forgotten.
		if err := l.Save(*ledgerPath); err != nil {
			return err
		}
	}
	for _, n := range notes {
		fmt.Fprintln(stdout, n)
	}
	if len(targets) == 0 {
		fmt.Fprintln(stdout, "No check-ins needed sending.")
	} else if sent > 0 {
		fmt.Fprintln(stdout, "\nRun email-check later to read the replies.")
	}
	return nil
}

func cmdEmailCheck(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("email-check", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	keyPath := keyFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "ledger", *ledgerPath); err != nil {
		return err
	}
	l, err := loadLedger(*ledgerPath, *keyPath)
	if err != nil {
		return err
	}
	s, err := mailSettings(l)
	if err != nil {
		return err
	}

	var waiting []*ledger.Holder
	since := now()
	for _, h := range l.Holders {
		if h.Pending != nil && h.Pending.SentMessageID != "" {
			waiting = append(waiting, h)
			if h.Pending.Issued.Before(since) {
				since = h.Pending.Issued
			}
		}
	}
	fmt.Fprintln(stdout, banner)
	if len(waiting) == 0 {
		fmt.Fprintln(stdout, "\nNo emailed check-ins are waiting for a reply.")
		return nil
	}
	pass, err := mailPassword()
	if err != nil {
		return err
	}
	replies, err := mailer.FetchReplies(s, pass, since.Add(-24*time.Hour), subjectTag(l))
	if err != nil {
		return err
	}
	// In the order the server received them, not the senders' own dates.
	sort.SliceStable(replies, func(i, j int) bool { return replies[i].When().Before(replies[j].When()) })

	fmt.Fprintln(stdout)
	read := 0
	verifyHint := func(h *ledger.Holder) {
		fmt.Fprintf(stdout, "  Read it yourself, then run: share-checkin verify -ledger %s -holder %d -code <code>\n", *ledgerPath, h.Index)
	}
	for _, h := range waiting {
		for _, r := range replies {
			p := h.Pending
			if p == nil {
				break // settled by an earlier reply
			}
			id := r.MessageID
			if id == "" {
				id = fmt.Sprintf("uid:%d", r.UID)
			}
			if l.ReplySeen(h.Index, id) {
				continue
			}
			when := r.When().Local().Format("2006-01-02 15:04")
			// A reply belongs to this check-in only if it refers to the
			// email that carried it. The subject alone is easy to copy, so
			// a message that only looks right is shown to the owner, never
			// read for a code.
			if !r.Refers(p.SentMessageID) {
				if strings.EqualFold(r.From, h.Email) && !r.When().Before(p.Issued) && !r.FailsAuth() {
					read++
					l.MarkReplySeen(h.Index, id, "not a reply to the check-in email; left for the owner to read", now())
					fmt.Fprintf(stdout, "%s sent an email (%s) that isn't a reply to the check-in email, so no code was read from it.\n", h.Label, when)
					verifyHint(h)
				}
				continue
			}
			read++
			switch {
			case !strings.EqualFold(r.From, h.Email):
				l.MarkReplySeen(h.Index, id, "ignored: sent from "+r.From, now())
				fmt.Fprintf(stdout, "Ignored a reply about %s's check-in from %s (%s): it isn't their address.\n", h.Label, r.From, when)
				continue
			case r.FailsAuth():
				l.MarkReplySeen(h.Index, id, "ignored: failed the sender check (DMARC)", now())
				fmt.Fprintf(stdout, "Ignored a reply claiming to be from %s (%s): the mail server says the sender is probably forged.\n", h.Label, when)
				continue
			case r.TooLarge:
				l.MarkReplySeen(h.Index, id, "too large to read; left for the owner to read", now())
				fmt.Fprintf(stdout, "%s's reply (%s) is too large to read here. No attempt was used.\n", h.Label, when)
				verifyHint(h)
				continue
			}
			// Numbers from our own email (quoted back in the reply) are
			// never taken as the holder's code.
			code, ok := mailer.ExtractCode(r.Text, mailer.Candidates(emailBody(l, h, p.Challenge))...)
			if !ok {
				l.MarkReplySeen(h.Index, id, "no single code found; left for the owner to read", now())
				fmt.Fprintf(stdout, "Couldn't read exactly one code in %s's reply (%s). No attempt was used.\n", h.Label, when)
				verifyHint(h)
				continue
			}
			l.MarkReplySeen(h.Index, id, "code read", now())
			res, err := l.Verify(h.Index, code, now())
			switch {
			case errors.Is(err, ledger.ErrExpired):
				fmt.Fprintf(stdout, "%s replied after the check-in expired. Send a new one with email-send.\n", h.Label)
			case err != nil:
				return err
			case res.Outcome == ledger.Verified:
				fmt.Fprintf(stdout, "Passed: %s still has a working share (replied %s).\n", h.Label, when)
			case res.Outcome == ledger.WrongCode:
				fmt.Fprintf(stdout, "Wrong code from %s (%s). %d tries left.\n", h.Label, when, res.AttemptsLeft)
			case res.Outcome == ledger.Failed:
				fmt.Fprintf(stdout, "Failed: %s's codes were wrong %d times. Talk to them; their share may be lost or damaged.\n",
					h.Label, ledger.MaxAttempts)
			}
		}
	}
	if err := l.Save(*ledgerPath); err != nil {
		return err
	}
	if read == 0 {
		fmt.Fprintln(stdout, "No new replies.")
	}
	var still []string
	for _, h := range waiting {
		if h.Pending != nil {
			still = append(still, h.Label)
		}
	}
	if len(still) > 0 {
		fmt.Fprintf(stdout, "Still waiting for: %s.\n", strings.Join(still, ", "))
	}
	return nil
}
