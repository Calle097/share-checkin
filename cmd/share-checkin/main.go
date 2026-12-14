// Command share-checkin splits a random key between holders and runs
// check-ins that confirm each holder still has a working share.
//
// This is a proof of concept. It is not audited; do not use it for real
// secrets.
package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"share-checkin/checkin"
	"share-checkin/kit"
	"share-checkin/ledger"
	"share-checkin/page"
	"share-checkin/recovery"
	"share-checkin/shamir"
	"share-checkin/share"
)

const banner = "share-checkin: PROOF OF CONCEPT. Not audited. Do not use it for real secrets."

// now is replaceable in tests.
var now = time.Now

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	commands := map[string]func([]string, io.Writer, io.Writer) error{
		"split":     cmdSplit,
		"combine":   cmdCombine,
		"answer":    cmdAnswer,
		"challenge": cmdChallenge,
		"verify":    cmdVerify,
		"status":    cmdStatus,
		"calendar":  cmdCalendar,
		"page":      cmdPage,
		"lock":      cmdLock,
		"unlock":    cmdUnlock,
		"reshare":   cmdReshare,
	}
	name := args[0]
	if name == "help" || name == "-h" || name == "--help" {
		usage(stdout)
		return 0
	}
	cmd, ok := commands[name]
	if !ok {
		fmt.Fprintf(stderr, "unknown command %q\n\n", name)
		usage(stderr)
		return 2
	}
	if err := cmd(args[1:], stdout, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, banner)
	fmt.Fprint(w, `
Usage: share-checkin <command> [flags]

Owner commands:
  split      Split a new random key into shares and create the ledger
  lock       Lock files and folders into an encrypted kit (no shares needed)
  challenge  Start a check-in with a holder
  verify     Check the code a holder read back
  status     Show who has checked in recently
  calendar   Export check-in reminders as a calendar file (.ics)
  reshare    Replace the key and all shares: remove or add holders, change k,
             and re-wrap existing kits so old shares stop opening them
  combine    Rebuild the key from shares and confirm it against the ledger
  page       Make a holder's offline check-in page from their share file

Holder commands:
  answer     Turn a challenge into a check-in code (what the check-in page does)
  unlock     Open a kit with enough shares and extract its files

Run "share-checkin <command> -h" for a command's flags.
`)
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func requireFlag(fs *flag.FlagSet, name, value string) error {
	if value == "" {
		return fmt.Errorf("%s: the -%s flag is required", fs.Name(), name)
	}
	return nil
}

func cmdSplit(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("split", stderr)
	k := fs.Int("k", 2, "how many shares are needed to rebuild the key")
	n := fs.Int("n", 3, "how many shares to make (one per holder)")
	labels := fs.String("labels", "", `holder labels, comma-separated (default "Holder 1,Holder 2,...")`)
	interval := fs.Int("interval", ledger.DefaultIntervalDays, "days between check-ins")
	out := fs.String("out", "", "new folder for the ledger and the shares (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "out", *out); err != nil {
		return err
	}
	if *k < 2 || *n < *k || *n > 255 {
		return fmt.Errorf("need 2 <= k <= n <= 255 (got k=%d, n=%d)", *k, *n)
	}
	var labelList []string
	if *labels != "" {
		for l := range strings.SplitSeq(*labels, ",") {
			labelList = append(labelList, strings.TrimSpace(l))
		}
		if len(labelList) != *n {
			return fmt.Errorf("%d labels given for %d holders", len(labelList), *n)
		}
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists; choose a new folder so nothing is overwritten", *out)
	}
	sharesDir := filepath.Join(*out, "shares")

	secret := make([]byte, share.ValueSize)
	defer clear(secret)
	rand.Read(secret) // never fails since Go 1.24
	var setID [share.SetIDSize]byte
	rand.Read(setID[:])

	shares, keys, err := makeShares(secret, setID, 1, *n, *k)
	if err != nil {
		return err
	}
	pages, err := writeShareFiles(sharesDir, shares)
	if err != nil {
		return err
	}
	fp, err := checkin.SecretFingerprint(secret, setID)
	if err != nil {
		return err
	}
	lockKey, err := kit.LockKey(secret, setID)
	if err != nil {
		return err
	}
	l, err := ledger.New(setID, 1, *k, keys, labelList, fp, lockKey, *interval, now())
	if err != nil {
		return err
	}
	ledgerPath := filepath.Join(*out, "ledger.json")
	if err := l.Save(ledgerPath); err != nil {
		return err
	}

	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nCreated set %s: %d shares, any %d rebuild the key.\n", l.SetLabel(), *n, *k)
	fmt.Fprintf(stdout, "  Ledger (you keep this):    %s\n", ledgerPath)
	fmt.Fprintf(stdout, "  Shares (hand these out):   %s\n", sharesDir)
	printPagesNote(stdout, pages)
	fmt.Fprintf(stdout, `
Next steps:
  1. Give each holder their share in person, and compare the set label (%s).
  2. Do a first check-in with each holder right away, to prove their share works:
       share-checkin challenge -ledger %s -holder 1
  3. Delete the shares folder from this computer once they are handed out.
     Keeping all the shares in one place defeats the point of splitting.
`, l.SetLabel(), ledgerPath)
	return nil
}

// makeShares splits secret k-of-n for a set and epoch, and derives each
// share's check key.
func makeShares(secret []byte, setID [share.SetIDSize]byte, epoch uint32, n, k int) ([]share.Share, []checkin.Key, error) {
	parts, err := shamir.Split(secret, n, k)
	if err != nil {
		return nil, nil, err
	}
	shares := make([]share.Share, len(parts))
	keys := make([]checkin.Key, len(parts))
	for i, p := range parts {
		s := share.Share{SetID: setID, Epoch: epoch, Threshold: byte(k), Total: byte(n), Index: p.X}
		copy(s.Value[:], p.Y)
		clear(p.Y)
		if keys[i], err = checkin.DeriveKey(s); err != nil {
			return nil, nil, err
		}
		shares[i] = s
	}
	return shares, keys, nil
}

// writeShareFiles writes share-N.txt for every share into dir, plus the
// holder page share-N.html when this build includes the check-in engine.
// It reports whether pages were written.
func writeShareFiles(dir string, shares []share.Share) (bool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	pages := true
	for _, s := range shares {
		base := filepath.Join(dir, fmt.Sprintf("share-%d", s.Index))
		if err := os.WriteFile(base+".txt", []byte(share.FormatFile(s)), 0o600); err != nil {
			return false, err
		}
		if !pages {
			continue
		}
		html, err := page.Generate(s)
		switch {
		case errors.Is(err, page.ErrAssetsMissing):
			pages = false
		case err != nil:
			return false, err
		default:
			if err := os.WriteFile(base+".html", html, 0o600); err != nil {
				return false, err
			}
		}
	}
	return pages, nil
}

func printPagesNote(w io.Writer, pages bool) {
	if pages {
		fmt.Fprintln(w, "    share-N.html is the holder's offline page; share-N.txt is a printable backup.")
	} else {
		fmt.Fprintln(w, "    Only share-N.txt was written: this build has no check-in engine, so no holder pages.")
		fmt.Fprintln(w, "    Run \"go generate ./page\", rebuild, then use \"share-checkin page\" to make them.")
	}
}

func readShare(path string) (share.Share, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return share.Share{}, err
	}
	s, err := share.ParseFile(string(data))
	if err != nil {
		return share.Share{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// rebuildSecret reads share files (text files or holder pages), checks that
// they belong together and are enough, and rebuilds the secret. It returns
// the first share for its set ID and epoch.
func rebuildSecret(files []string) ([]byte, share.Share, error) {
	if len(files) < 2 {
		return nil, share.Share{}, errors.New("give at least two share files")
	}
	var shares []share.Share
	seen := map[byte]string{}
	for _, f := range files {
		s, err := readShare(f)
		if err != nil {
			return nil, share.Share{}, err
		}
		if len(shares) > 0 && (s.SetID != shares[0].SetID || s.Epoch != shares[0].Epoch) {
			return nil, share.Share{}, fmt.Errorf("%s belongs to a different set or epoch than %s", f, files[0])
		}
		if other, dup := seen[s.Index]; dup {
			return nil, share.Share{}, fmt.Errorf("%s and %s are the same share (number %d)", other, f, s.Index)
		}
		seen[s.Index] = f
		shares = append(shares, s)
	}
	if k := int(shares[0].Threshold); len(shares) < k {
		return nil, share.Share{}, fmt.Errorf("this set needs %d different shares; only %d given", k, len(shares))
	}
	return recovery.Secret(shares)
}

// checkAgainstLedger confirms a rebuilt secret against a ledger's fingerprint.
func checkAgainstLedger(path string, secret []byte, s share.Share) error {
	l, err := ledger.Load(path)
	if err != nil {
		return err
	}
	if l.SetLabel() != s.SetLabel() {
		return fmt.Errorf("the shares are from set %s, the ledger is for set %s", s.SetLabel(), l.SetLabel())
	}
	ok, err := l.MatchesSecret(secret)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the rebuilt key does NOT match the ledger's fingerprint: a share is wrong or damaged")
	}
	return nil
}

func cmdCombine(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("combine", stderr)
	ledgerPath := fs.String("ledger", "", "ledger to confirm the rebuilt key against (optional)")
	show := fs.Bool("show-key", false, "print the rebuilt key (for testing only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	secret, first, err := rebuildSecret(fs.Args())
	if err != nil {
		return err
	}
	defer clear(secret)

	fmt.Fprintln(stdout, banner)
	if *ledgerPath != "" {
		if err := checkAgainstLedger(*ledgerPath, secret, first); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "\nRebuilt the key from %d shares. It matches the ledger's fingerprint.\n", len(fs.Args()))
	} else {
		fp, err := checkin.SecretFingerprint(secret, first.SetID)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "\nRebuilt a key from %d shares. Fingerprint: %x\n", len(fs.Args()), fp)
		fmt.Fprintln(stdout, "Give -ledger to confirm it is the right key.")
	}
	if *show {
		fmt.Fprintf(stdout, "Key: %x\n", secret)
	}
	return nil
}

func cmdAnswer(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("answer", stderr)
	sharePath := fs.String("share", "", "your share file (required)")
	challenge := fs.String("challenge", "", "the number you were given, like 123-456-7897 (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "share", *sharePath); err != nil {
		return err
	}
	if err := requireFlag(fs, "challenge", *challenge); err != nil {
		return err
	}
	s, err := readShare(*sharePath)
	if err != nil {
		return err
	}
	code, err := checkin.Answer(s, *challenge)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nCheck-in code: %s\n", checkin.FormatResponse(code))
	fmt.Fprintln(stdout, "\nRead this code back to the person who started the check-in.")
	fmt.Fprintln(stdout, "Never send your share itself, and ignore check-ins that come with a link or a file.")
	return nil
}

func loadLedgerAndHolder(fs *flag.FlagSet, ledgerPath string, holder int) (*ledger.Ledger, *ledger.Holder, error) {
	if err := requireFlag(fs, "ledger", ledgerPath); err != nil {
		return nil, nil, err
	}
	if holder == 0 {
		return nil, nil, fmt.Errorf("%s: the -holder flag is required", fs.Name())
	}
	l, err := ledger.Load(ledgerPath)
	if err != nil {
		return nil, nil, err
	}
	h, err := l.Holder(holder)
	if err != nil {
		return nil, nil, err
	}
	return l, h, nil
}

func cmdChallenge(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("challenge", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	holder := fs.Int("holder", 0, "holder number (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	l, h, err := loadLedgerAndHolder(fs, *ledgerPath, *holder)
	if err != nil {
		return err
	}
	c, err := l.IssueChallenge(*holder, now())
	if err != nil {
		return err
	}
	if err := l.Save(*ledgerPath); err != nil {
		return err
	}
	pretty := checkin.FormatChallenge(c)
	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nChallenge for %s (share %d): %s\n", h.Label, h.Index, pretty)
	fmt.Fprintf(stdout, "It works once, allows %d tries, and expires in %d days.\n",
		ledger.MaxAttempts, int(ledger.ChallengeLifetime.Hours()/24))
	fmt.Fprintf(stdout, `
Message you can send by phone, text or email:

  Hi, it's time for our share check-in (set %s, version %d). Open your share
  page (the one I gave you in person), type in this number: %s
  and send me back the 6-digit code it shows. Never send the share itself,
  and ignore any check-in message that includes a link or a file.

When they reply:
  share-checkin verify -ledger %s -holder %d -code <their code>
`, l.SetLabel(), l.Epoch, pretty, *ledgerPath, h.Index)
	return nil
}

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("verify", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	holder := fs.Int("holder", 0, "holder number (required)")
	code := fs.String("code", "", "the 6-digit code the holder read back (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "code", *code); err != nil {
		return err
	}
	l, h, err := loadLedgerAndHolder(fs, *ledgerPath, *holder)
	if err != nil {
		return err
	}
	res, err := l.Verify(*holder, *code, now())
	// Save even after a wrong code or an expiry, so attempts are counted.
	if err == nil || errors.Is(err, ledger.ErrExpired) {
		if saveErr := l.Save(*ledgerPath); saveErr != nil {
			return saveErr
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, banner)
	switch res.Outcome {
	case ledger.Verified:
		fmt.Fprintf(stdout, "\nPassed: %s still has a working share.\n", h.Label)
	case ledger.WrongCode:
		fmt.Fprintf(stdout, "\nWrong code. %d tries left. Ask them to check the number they typed.\n", res.AttemptsLeft)
	case ledger.Failed:
		fmt.Fprintf(stdout, "\nFailed: %s could not answer in %d tries.\n", h.Label, ledger.MaxAttempts)
		fmt.Fprintln(stdout, "Their share may be lost or damaged. Talk to them; if it is gone, reshare")
		fmt.Fprintln(stdout, "(resharing is not built yet in this proof of concept).")
	}
	return nil
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("status", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "ledger", *ledgerPath); err != nil {
		return err
	}
	l, err := ledger.Load(*ledgerPath)
	if err != nil {
		return err
	}
	t := now()
	r := l.Status(t)
	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nSet %s, epoch %d: any %d of %d shares rebuild the key. Check-in every %d days.\n\n",
		l.SetLabel(), l.Epoch, r.Threshold, r.Total, l.IntervalDays)

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tHOLDER\tSTATE\tLAST PASSED\tNEXT DUE")
	for _, h := range r.Holders {
		last := "-"
		if h.LastVerified != nil {
			last = h.LastVerified.Local().Format("2006-01-02")
		}
		due := h.NextDue.Local().Format("2006-01-02")
		if !h.NextDue.After(t) {
			due = "now"
		}
		state := string(h.State)
		if h.Pending {
			state += " (challenge open)"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", h.Index, h.Label, state, last, due)
	}
	tw.Flush()

	fmt.Fprintf(stdout, "\n%d of %d holders passed a check-in within the last %d days (%d needed): ",
		r.Current, r.Total, l.IntervalDays, r.Threshold)
	if r.Healthy() {
		fmt.Fprintln(stdout, "OK.")
	} else {
		fmt.Fprintln(stdout, "AT RISK.")
		fmt.Fprintln(stdout, "Run check-ins now. If too few holders can pass, reshare before more shares are lost.")
	}

	if len(l.Kits) > 0 {
		fmt.Fprintf(stdout, "\nKits (%d):\n", len(l.Kits))
		for _, k := range l.Kits {
			state := "current"
			if k.Epoch != l.Epoch {
				state = fmt.Sprintf("still on epoch %d: the old shares open it; delete it or lock its files again", k.Epoch)
			}
			if _, err := os.Stat(k.Path); err != nil {
				state += " (not found at this path)"
			}
			fmt.Fprintf(stdout, "  %s  %s\n", k.Path, state)
		}
	}
	if n := len(l.Retired); n > 0 {
		last := l.Retired[n-1]
		fmt.Fprintf(stdout, "\nReshared %d time(s). Epoch %d was retired on %s", n, last.Epoch, last.Retired.Local().Format("2006-01-02"))
		if last.Reason != "" {
			fmt.Fprintf(stdout, " (%s)", last.Reason)
		}
		fmt.Fprintln(stdout, ".")
	}
	return nil
}

// listFlag collects a flag that may be given several times.
type listFlag []string

func (f *listFlag) String() string     { return strings.Join(*f, ", ") }
func (f *listFlag) Set(v string) error { *f = append(*f, v); return nil }

func cmdReshare(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("reshare", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	out := fs.String("out", "", "new folder for the new shares (required)")
	k := fs.Int("k", 0, "shares needed after the reshare (default: unchanged)")
	remove := fs.String("remove", "", "holder numbers to remove, comma-separated, such as 2 or 2,3")
	add := fs.String("add", "", "labels of holders to add, comma-separated")
	reason := fs.String("reason", "", "why you are resharing, kept in the ledger (optional)")
	var extraKits listFlag
	fs.Var(&extraKits, "kit", "a kit the ledger doesn't list, to re-wrap too (can be repeated)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "ledger", *ledgerPath); err != nil {
		return err
	}
	if err := requireFlag(fs, "out", *out); err != nil {
		return err
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists; choose a new folder so nothing is overwritten", *out)
	}
	l, err := ledger.Load(*ledgerPath)
	if err != nil {
		return err
	}

	// The new holder list: current holders minus removed ones, plus added.
	removed := map[int]bool{}
	if *remove != "" {
		for part := range strings.SplitSeq(*remove, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil {
				return fmt.Errorf("-remove: %q is not a holder number", part)
			}
			if _, err := l.Holder(n); err != nil {
				return err
			}
			removed[n] = true
		}
	}
	var labels []string
	for _, h := range l.Holders {
		if !removed[h.Index] {
			labels = append(labels, h.Label)
		}
	}
	if *add != "" {
		for part := range strings.SplitSeq(*add, ",") {
			if label := strings.TrimSpace(part); label != "" {
				labels = append(labels, label)
			}
		}
	}
	threshold := *k
	if threshold == 0 {
		threshold = l.Threshold
	}
	if threshold < 2 || threshold > len(labels) || len(labels) > 255 {
		return fmt.Errorf("after the change there would be %d holders with %d needed; use -k to set 2 to %d",
			len(labels), threshold, len(labels))
	}
	if len(removed) == 0 && *add == "" && *k == 0 {
		fmt.Fprintln(stdout, "No holders added or removed: resharing gives everyone a new share and retires the old ones.")
	}

	// The current secret, from the current shares.
	secret, first, err := rebuildSecret(fs.Args())
	if err != nil {
		return err
	}
	defer clear(secret)
	if first.Epoch != l.Epoch {
		return fmt.Errorf("these shares are from epoch %d, but the ledger is at epoch %d", first.Epoch, l.Epoch)
	}
	if err := checkAgainstLedger(*ledgerPath, secret, first); err != nil {
		return err
	}
	setID, err := l.SetIDBytes()
	if err != nil {
		return err
	}
	oldKey, err := kit.UnlockKey(secret, setID)
	if err != nil {
		return err
	}

	// A brand-new secret for the next epoch.
	nextEpoch := l.Epoch + 1
	newSecret := make([]byte, share.ValueSize)
	defer clear(newSecret)
	rand.Read(newSecret)
	shares, keys, err := makeShares(newSecret, setID, nextEpoch, len(labels), threshold)
	if err != nil {
		return err
	}
	newLockKey, err := kit.LockKey(newSecret, setID)
	if err != nil {
		return err
	}
	fp, err := checkin.SecretFingerprint(newSecret, setID)
	if err != nil {
		return err
	}

	// The kits to carry forward: the ledger's kits of this epoch, plus any
	// named with -kit.
	type job struct {
		path, id, tmp string
		extra         bool // named with -kit, not yet in the ledger
	}
	var jobs []*job
	var missing []string
	seen := map[string]bool{}
	for _, rec := range l.Kits {
		if rec.Epoch != l.Epoch {
			continue
		}
		if _, id, err := kit.Inspect(rec.Path); err != nil || id != rec.ID {
			missing = append(missing, rec.Path)
			continue
		}
		jobs = append(jobs, &job{path: rec.Path, id: rec.ID})
		seen[strings.ToLower(rec.Path)] = true
	}
	for _, p := range extraKits {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		if seen[strings.ToLower(abs)] {
			continue
		}
		h, id, err := kit.Inspect(abs)
		if err != nil {
			return fmt.Errorf("nothing was changed: %w", err)
		}
		if h.SetID != setID || h.Epoch != l.Epoch {
			return fmt.Errorf("nothing was changed: %s is not a kit of set %s, epoch %d", abs, l.SetLabel(), l.Epoch)
		}
		jobs = append(jobs, &job{path: abs, id: id, extra: true})
		seen[strings.ToLower(abs)] = true
	}

	// Verify every kit and prepare its re-wrapped copy. Nothing changes yet.
	cleanup := func() {
		for _, j := range jobs {
			if j.tmp != "" {
				os.Remove(j.tmp)
			}
		}
	}
	for _, j := range jobs {
		j.tmp, err = kit.RewrapToTemp(j.path, oldKey, newLockKey, kit.Header{SetID: setID, Epoch: nextEpoch})
		if err != nil {
			cleanup()
			return fmt.Errorf("nothing was changed: %w", err)
		}
	}
	sharesDir := filepath.Join(*out, "shares")
	pages, err := writeShareFiles(sharesDir, shares)
	if err != nil {
		cleanup()
		os.RemoveAll(*out)
		return fmt.Errorf("nothing was changed: %w", err)
	}

	// Commit: replace the kits, then move the ledger to the new epoch.
	var rewrapped []string
	for _, j := range jobs {
		if err := os.Rename(j.tmp, j.path); err != nil {
			cleanup()
			return fmt.Errorf("could not replace %s (%v); %d kits were already re-wrapped and the ledger was NOT updated. The new shares are in %s",
				j.path, err, len(rewrapped), sharesDir)
		}
		j.tmp = ""
		rewrapped = append(rewrapped, j.id)
	}
	from := l.Epoch
	if err := l.Advance(threshold, keys, labels, fp, newLockKey, *reason, rewrapped, now()); err != nil {
		return err
	}
	for _, j := range jobs {
		if j.extra {
			l.RecordKit(j.id, j.path, l.Epoch, now())
		}
	}
	if err := l.Save(*ledgerPath); err != nil {
		return fmt.Errorf("the kits were re-wrapped but the ledger could not be saved (%v). The new shares are in %s", err, sharesDir)
	}

	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nReshared set %s from epoch %d to epoch %d. Any %d of %d shares now rebuild the key.\n",
		l.SetLabel(), from, l.Epoch, l.Threshold, l.Total)
	fmt.Fprintf(stdout, "  New shares (hand these out): %s\n", sharesDir)
	printPagesNote(stdout, pages)
	for _, h := range l.Holders {
		fmt.Fprintf(stdout, "    share-%d  %s\n", h.Index, h.Label)
	}
	fmt.Fprintf(stdout, "  Kits re-wrapped for the new shares: %d\n", len(rewrapped))
	for _, m := range missing {
		fmt.Fprintf(stdout, "  NOT re-wrapped (not found): %s\n", m)
		fmt.Fprintln(stdout, "    Only the old shares can open it. If you find it, delete it or lock its files again.")
	}
	fmt.Fprintf(stdout, `
Next steps:
  1. Give each holder their new page in person, and do a first check-in with each.
  2. Ask every holder to destroy their old page and any printed copy. Old shares can't
     open your re-wrapped kits or pass check-ins, but they still open any copy of a kit
     made before today, so delete old kit copies too (backups, holders' copies).
  3. Delete the new shares folder from this computer once they are handed out.
`)
	return nil
}

func cmdPage(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("page", stderr)
	sharePath := fs.String("share", "", "the holder's share file (required)")
	out := fs.String("out", "", "page to write, such as share-2.html (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "share", *sharePath); err != nil {
		return err
	}
	if err := requireFlag(fs, "out", *out); err != nil {
		return err
	}
	s, err := readShare(*sharePath)
	if err != nil {
		return err
	}
	html, err := page.Generate(s)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, html, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote the check-in page for set %s, share %d of %d, to %s.\n", s.SetLabel(), s.Index, s.Total, *out)
	fmt.Fprintln(stdout, "Hand it over in person; never send it by email or link.")
	return nil
}

func cmdLock(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("lock", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required; only its public lock key is used)")
	out := fs.String("out", "", "kit file to create, such as kit.sckit (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "ledger", *ledgerPath); err != nil {
		return err
	}
	if err := requireFlag(fs, "out", *out); err != nil {
		return err
	}
	inputs := fs.Args()
	if len(inputs) == 0 {
		return errors.New("lock: name the files and folders to lock")
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists; choose a new name so nothing is overwritten", *out)
	}
	l, err := ledger.Load(*ledgerPath)
	if err != nil {
		return err
	}
	lockKey, err := l.LockKeyBytes()
	if err != nil {
		return err
	}
	setID, err := l.SetIDBytes()
	if err != nil {
		return err
	}

	// Write to a temporary file and rename it at the end, so a failure
	// never leaves a half-written kit behind.
	tmp, err := os.CreateTemp(filepath.Dir(*out), "."+filepath.Base(*out)+".partial-*")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	w, err := kit.NewWriter(bw, lockKey, kit.Header{SetID: setID, Epoch: l.Epoch})
	if err != nil {
		return err
	}
	sum, err := kit.WriteArchive(w, inputs)
	if err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), *out); err != nil {
		return err
	}
	ok = true

	// Remember the kit, so a reshare can find and re-wrap it.
	var warning string
	if abs, err := filepath.Abs(*out); err != nil {
		warning = err.Error()
	} else if _, id, err := kit.Inspect(abs); err != nil {
		warning = err.Error()
	} else {
		l.RecordKit(id, abs, l.Epoch, now())
		if err := l.Save(*ledgerPath); err != nil {
			warning = err.Error()
		}
	}

	info, _ := os.Stat(*out)
	fmt.Fprintln(stdout, banner)
	if warning != "" {
		fmt.Fprintf(stdout, "\nWarning: the kit was made, but the ledger could not record it (%s).\n", warning)
		fmt.Fprintln(stdout, "A future reshare will only re-wrap it if you name it with -kit.")
	}
	fmt.Fprintf(stdout, "\nLocked %d files (%s) into %s (%s), for set %s.\n",
		sum.Files, size(sum.Bytes), *out, size(info.Size()), l.SetLabel())
	fmt.Fprintf(stdout, "Opening it needs any %d of the %d shares. Your original files were not changed.\n", l.Threshold, l.Total)
	for _, s := range sum.Skipped {
		fmt.Fprintf(stdout, "  Skipped (not a regular file): %s\n", s)
	}
	return nil
}

func cmdUnlock(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("unlock", stderr)
	kitPath := fs.String("kit", "", "the kit file to open (required)")
	out := fs.String("out", "", "new folder to put the files in (required)")
	ledgerPath := fs.String("ledger", "", "ledger to confirm the rebuilt key against (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "kit", *kitPath); err != nil {
		return err
	}
	if err := requireFlag(fs, "out", *out); err != nil {
		return err
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists; choose a new folder", *out)
	}

	secret, first, err := rebuildSecret(fs.Args())
	if err != nil {
		return err
	}
	defer clear(secret)
	if *ledgerPath != "" {
		if err := checkAgainstLedger(*ledgerPath, secret, first); err != nil {
			return err
		}
	}
	f, err := os.Open(*kitPath)
	if err != nil {
		return err
	}
	defer f.Close()
	// OpenKit verifies the whole kit before returning anything.
	data, err := recovery.OpenKit(bufio.NewReader(f), secret, first)
	if err != nil {
		return err
	}
	sum, err := kit.ExtractArchive(data, *out, kit.DefaultLimits)
	clear(data)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nUnlocked %d files (%s) into %s.\n", sum.Files, size(sum.Bytes), *out)
	return nil
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

func cmdCalendar(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("calendar", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	out := fs.String("out", "", "calendar file to write, such as checkins.ics (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "ledger", *ledgerPath); err != nil {
		return err
	}
	if err := requireFlag(fs, "out", *out); err != nil {
		return err
	}
	l, err := ledger.Load(*ledgerPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(l.Calendar(now())), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote %d check-in reminders to %s. Open it to add them to your calendar.\n", l.Total, *out)
	return nil
}
