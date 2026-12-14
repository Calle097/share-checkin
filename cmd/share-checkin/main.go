// Command share-checkin splits a random key between holders and runs
// check-ins that confirm each holder still has a working share.
//
// This is a proof of concept. It is not audited; do not use it for real
// secrets.
package main

import (
	"bufio"
	"bytes"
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
		"handover":  cmdHandover,

		"encrypt-ledger": cmdEncryptLedger,
		"rebuild-ledger": cmdRebuildLedger,

		"email-setup":  cmdEmailSetup,
		"holder-email": cmdHolderEmail,
		"email-send":   cmdEmailSend,
		"email-check":  cmdEmailCheck,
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
  handover   Prepare a folder per holder: their page, copies of the kits, and a
             plain-language note, to hand over in person
  challenge  Start a check-in with a holder
  verify     Check the code a holder read back
  status     Show who has checked in recently
  calendar   Export check-in reminders as a calendar file (.ics)
  reshare    Replace the key and all shares: remove or add holders, change k,
             and re-wrap existing kits so old shares stop opening them
  combine    Rebuild the key from shares and confirm it against the ledger
  page       Make a holder's offline check-in page from their share file

  encrypt-ledger  Encrypt a ledger made by an earlier version, with a new key file
  rebuild-ledger  Make a new ledger from k shares, if the ledger or its key is lost

Check-ins by email (optional):
  email-setup     Save your mail account's servers (never the password)
  holder-email    Set the address a holder's check-ins go to
  email-send      Email check-ins to holders who are due
  email-check     Read the replies and verify the codes in them

The ledger is encrypted. Commands that use it take its key file with -key,
or from the SHARE_CHECKIN_KEY environment variable.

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
	keyOut := fs.String("key-out", "", "where to write the ledger's key file (default: ledger-key.txt in the new folder)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "out", *out); err != nil {
		return err
	}
	keyPath := *keyOut
	if keyPath == "" {
		keyPath = filepath.Join(*out, "ledger-key.txt")
	} else {
		if _, err := os.Lstat(keyPath); err == nil {
			return fmt.Errorf("%s already exists; choose a new name so nothing is overwritten", keyPath)
		}
		if info, err := os.Stat(filepath.Dir(keyPath)); err != nil || !info.IsDir() {
			return fmt.Errorf("the folder for %s doesn't exist", keyPath)
		}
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
	// If anything fails from here on, remove what was written: a full set
	// of shares must never be left lying around.
	ok, keyWritten := false, false
	defer func() {
		if !ok {
			os.RemoveAll(*out)
			if keyWritten && *keyOut != "" {
				os.Remove(keyPath) // only the key file this run made
			}
		}
	}()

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
	seed, err := kit.SigningSeed(secret, setID)
	if err != nil {
		return err
	}
	l, err := ledger.New(setID, 1, *k, keys, labelList, fp, lockKey, seed, *interval, now())
	if err != nil {
		return err
	}
	key := ledger.NewKey()
	l.SetKey(&key)
	if err := writeKeyFile(keyPath, key, l.SetLabel()); err != nil {
		return err
	}
	keyWritten = true
	ledgerPath := filepath.Join(*out, "ledger.json")
	if err := l.Save(ledgerPath); err != nil {
		return err
	}
	ok = true

	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nCreated set %s: %d shares, any %d rebuild the key.\n", l.SetLabel(), *n, *k)
	fmt.Fprintf(stdout, "  Ledger (you keep this, encrypted): %s\n", ledgerPath)
	fmt.Fprintf(stdout, "  Ledger key (keep it elsewhere):    %s\n", keyPath)
	fmt.Fprintf(stdout, "  Shares (hand these out):           %s\n", sharesDir)
	printPagesNote(stdout, pages)
	fmt.Fprintf(stdout, `
Next steps:
  1. Move the ledger key away from the ledger: to a USB stick, a password manager
     or a printout. Give it to commands with -key, or set %s to its path.
  2. Give each holder their share in person, and compare the set label (%s).
  3. Do a first check-in with each holder right away, to prove their share works:
       share-checkin challenge -ledger %s -key <ledger key> -holder 1
  4. Delete the shares folder from this computer once they are handed out.
     Keeping all the shares in one place defeats the point of splitting.
`, keyEnv, l.SetLabel(), ledgerPath)
	return nil
}

func cmdEncryptLedger(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("encrypt-ledger", stderr)
	ledgerPath := fs.String("ledger", "", "the plain ledger to encrypt (required)")
	keyOut := fs.String("key-out", "", "where to write the new key file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "ledger", *ledgerPath); err != nil {
		return err
	}
	if err := requireFlag(fs, "key-out", *keyOut); err != nil {
		return err
	}
	l, err := ledger.Load(*ledgerPath)
	if errors.Is(err, ledger.ErrNeedKey) {
		return errors.New("this ledger is already encrypted")
	}
	if err != nil {
		return err
	}
	key := ledger.NewKey()
	if err := writeKeyFile(*keyOut, key, l.SetLabel()); err != nil {
		return err
	}
	l.SetKey(&key)
	if err := l.Save(*ledgerPath); err != nil {
		return err
	}
	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nEncrypted the ledger %s. Its key is in %s.\n", *ledgerPath, *keyOut)
	fmt.Fprintf(stdout, "Keep the key away from the ledger, and give it with -key or %s.\n", keyEnv)
	return nil
}

// cmdRebuildLedger makes a new ledger from k shares, for when the ledger or
// its key is lost. k shares determine every share of the set, so every
// holder's check key can be recomputed, along with the lock key and the
// fingerprint. The history and the list of kits can't be.
func cmdRebuildLedger(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("rebuild-ledger", stderr)
	out := fs.String("out", "", "new folder for the rebuilt ledger and its key (required)")
	labels := fs.String("labels", "", `holder labels, comma-separated (default "Holder 1,Holder 2,...")`)
	interval := fs.Int("interval", ledger.DefaultIntervalDays, "days between check-ins")
	var kits listFlag
	fs.Var(&kits, "kit", "a kit of this set to verify the shares against and record (can be repeated)")
	if err := fs.Parse(args); err != nil {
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
	total := int(first.Total)
	var labelList []string
	if *labels != "" {
		for l := range strings.SplitSeq(*labels, ",") {
			labelList = append(labelList, strings.TrimSpace(l))
		}
		if len(labelList) != total {
			return fmt.Errorf("%d labels given for the set's %d holders", len(labelList), total)
		}
	}

	// Every share of the set, recomputed from the ones given.
	var given []shamir.Share
	for _, f := range fs.Args() {
		s, err := readShare(f)
		if err != nil {
			return err
		}
		given = append(given, shamir.Share{X: s.Index, Y: s.Value[:]})
	}
	// Shares beyond k must fit the polynomial the first k define.
	need := int(first.Threshold)
	for _, extra := range given[need:] {
		v, err := shamir.Interpolate(given[:need], extra.X)
		if err != nil {
			return err
		}
		if !bytes.Equal(v, extra.Y) {
			return errors.New("the shares don't fit together: at least one is wrong or damaged")
		}
	}
	keys := make([]checkin.Key, total)
	for i := range total {
		value, err := shamir.Interpolate(given, byte(i+1))
		if err != nil {
			return err
		}
		s := share.Share{SetID: first.SetID, Epoch: first.Epoch, Threshold: first.Threshold, Total: first.Total, Index: byte(i + 1)}
		copy(s.Value[:], value)
		clear(value)
		if keys[i], err = checkin.DeriveKey(s); err != nil {
			return err
		}
	}

	// Kits named with -kit prove the shares are right (with exactly k shares
	// nothing else can) and are recorded in the new ledger.
	type kitInfo struct{ path, id string }
	var verified []kitInfo
	for _, p := range kits {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		f, err := os.Open(abs)
		if err != nil {
			return err
		}
		archive, err := recovery.OpenKit(bufio.NewReader(f), secret, first)
		f.Close()
		clear(archive)
		if err != nil {
			return fmt.Errorf("%s: %w", abs, err)
		}
		_, id, err := kit.Inspect(abs)
		if err != nil {
			return err
		}
		verified = append(verified, kitInfo{abs, id})
	}

	fp, err := checkin.SecretFingerprint(secret, first.SetID)
	if err != nil {
		return err
	}
	lockKey, err := kit.LockKey(secret, first.SetID)
	if err != nil {
		return err
	}
	seed, err := kit.SigningSeed(secret, first.SetID) // the same signing key as before
	if err != nil {
		return err
	}
	l, err := ledger.New(first.SetID, first.Epoch, int(first.Threshold), keys, labelList, fp, lockKey, seed, *interval, now())
	if err != nil {
		return err
	}
	for _, v := range verified {
		l.RecordKit(v.id, v.path, l.Epoch, now())
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	key := ledger.NewKey()
	l.SetKey(&key)
	keyPath := filepath.Join(*out, "ledger-key.txt")
	if err := writeKeyFile(keyPath, key, l.SetLabel()); err != nil {
		return err
	}
	ledgerPath := filepath.Join(*out, "ledger.json")
	if err := l.Save(ledgerPath); err != nil {
		return err
	}

	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nRebuilt the ledger for set %s, epoch %d: %d holders, any %d rebuild the key.\n",
		l.SetLabel(), l.Epoch, l.Total, l.Threshold)
	fmt.Fprintf(stdout, "  Ledger: %s\n  Ledger key (keep it elsewhere): %s\n", ledgerPath, keyPath)
	if len(verified) > 0 {
		fmt.Fprintf(stdout, "  The shares opened %d kit(s), which are recorded.\n", len(verified))
	} else {
		fmt.Fprintln(stdout, "  Tip: name a kit with -kit to prove the shares are the right ones.")
	}
	fmt.Fprintln(stdout, "\nThe check-in history and the list of kits could not be recovered. Name other kits")
	fmt.Fprintln(stdout, "with -kit in your next reshare, so they are re-wrapped too.")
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
func checkAgainstLedger(path, keyPath string, secret []byte, s share.Share) error {
	l, err := loadLedger(path, keyPath)
	if err != nil {
		return err
	}
	id, err := l.SetIDBytes()
	if err != nil {
		return err
	}
	if id != s.SetID { // compare the full set IDs, not just the short labels
		return fmt.Errorf("the shares are from set %s, the ledger is for another set (%s)", s.SetLabel(), l.SetLabel())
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
	keyPath := keyFlag(fs)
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
		if err := checkAgainstLedger(*ledgerPath, *keyPath, secret, first); err != nil {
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

// keyEnv names the environment variable that can hold the ledger key file's
// path, so it needn't be given with -key every time.
const keyEnv = "SHARE_CHECKIN_KEY"

// keyFlag adds the -key flag for the ledger's key file.
func keyFlag(fs *flag.FlagSet) *string {
	return fs.String("key", "", "the ledger's key file (or set "+keyEnv+")")
}

// loadLedger loads a ledger, decrypting it with the key file from -key or
// the SHARE_CHECKIN_KEY environment variable when it is encrypted.
func loadLedger(path, keyPath string) (*ledger.Ledger, error) {
	if keyPath == "" {
		keyPath = os.Getenv(keyEnv)
	}
	var key *ledger.Key
	if keyPath != "" {
		k, err := ledger.ReadKeyFile(keyPath)
		if err != nil {
			return nil, err
		}
		key = &k
	}
	return ledger.LoadWithKey(path, key)
}

// checkNotStale refuses a ledger that is older than the kits it lists: if
// a recorded kit file has a higher epoch than the ledger, a reshare has
// happened since, and this ledger is an old copy (a restored backup, say).
// Using it would lock new kits that the revoked shares could open.
func checkNotStale(l *ledger.Ledger) error {
	id, err := l.SetIDBytes()
	if err != nil {
		return err
	}
	for _, rec := range l.Kits {
		h, _, err := kit.Inspect(rec.Path)
		if err == nil && h.SetID == id && h.Epoch > l.Epoch {
			return fmt.Errorf("this ledger is out of date: the kit %s is version %d, but the ledger is version %d "+
				"(is it an old backup?). Use the current ledger; if it is lost, make a new one with rebuild-ledger",
				rec.Path, h.Epoch, l.Epoch)
		}
	}
	return nil
}

// createExclusive creates path for writing, failing if it already exists.
func createExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; choose a new name so nothing is overwritten", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// writeKeyFile writes a new ledger key file, refusing to overwrite one.
func writeKeyFile(path string, k ledger.Key, setLabel string) error {
	return createExclusive(path, []byte(ledger.FormatKeyFile(k, setLabel)))
}

func loadLedgerAndHolder(fs *flag.FlagSet, ledgerPath, keyPath string, holder int) (*ledger.Ledger, *ledger.Holder, error) {
	if err := requireFlag(fs, "ledger", ledgerPath); err != nil {
		return nil, nil, err
	}
	if holder == 0 {
		return nil, nil, fmt.Errorf("%s: the -holder flag is required", fs.Name())
	}
	l, err := loadLedger(ledgerPath, keyPath)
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
	keyPath := keyFlag(fs)
	holder := fs.Int("holder", 0, "holder number (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	l, h, err := loadLedgerAndHolder(fs, *ledgerPath, *keyPath, *holder)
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
	keyPath := keyFlag(fs)
	holder := fs.Int("holder", 0, "holder number (required)")
	code := fs.String("code", "", "the 6-digit code the holder read back (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlag(fs, "code", *code); err != nil {
		return err
	}
	l, h, err := loadLedgerAndHolder(fs, *ledgerPath, *keyPath, *holder)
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
	if errors.Is(err, ledger.ErrMalformedCode) {
		return fmt.Errorf("%q isn't a 6-digit code; no attempt was used. Check what they read out and try again", *code)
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
		fmt.Fprintln(stdout, "(share-checkin reshare) so the lost share stops working.")
	}
	return nil
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("status", stderr)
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
	t := now()
	r := l.Status(t)
	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nSet %s, epoch %d: any %d of %d shares rebuild the key. Check-in every %d days.\n",
		l.SetLabel(), l.Epoch, r.Threshold, r.Total, l.IntervalDays)
	if l.Encrypted() {
		fmt.Fprintln(stdout, "The ledger is encrypted.")
	} else {
		fmt.Fprintln(stdout, "WARNING: the ledger is not encrypted. Run: share-checkin encrypt-ledger -ledger <ledger> -key-out <new key file>")
	}
	if err := checkNotStale(l); err != nil {
		fmt.Fprintln(stdout, "WARNING: "+err.Error())
	}
	fmt.Fprintln(stdout)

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
		switch {
		case h.Emailed:
			state += " (challenge emailed)"
		case h.Pending:
			state += " (challenge open)"
		case h.Expired:
			state += " (challenge expired)"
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
		missing := l.MissingFromBundles()
		id, _ := l.SetIDBytes()
		for _, k := range l.Kits {
			// Describe what is actually at the path, not just the record.
			h, fileID, err := kit.Inspect(k.Path)
			var state string
			switch {
			case errors.Is(err, os.ErrNotExist):
				state = "not found at this path"
			case err != nil:
				state = "can't be read: " + err.Error()
			case h.SetID != id || fileID != k.ID:
				state = "the file at this path is a different kit than the one recorded"
			case h.Epoch > l.Epoch:
				state = fmt.Sprintf("newer (version %d) than this ledger: this ledger is out of date", h.Epoch)
			case h.Epoch < l.Epoch:
				state = fmt.Sprintf("still on version %d: the old shares open it; delete it or lock its files again", h.Epoch)
			default:
				state = "current"
				if ids := missing[k.ID]; len(ids) > 0 {
					nums := make([]string, len(ids))
					for i, n := range ids {
						nums[i] = strconv.Itoa(n)
					}
					state += "; not yet in the handover bundles of holder(s) " + strings.Join(nums, ", ")
				}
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

// holderList reads a -holders value such as "1,3", naming each holder once
// even if a number is repeated.
func holderList(l *ledger.Ledger, list string) ([]*ledger.Holder, error) {
	var out []*ledger.Holder
	seen := map[int]bool{}
	for part := range strings.SplitSeq(list, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("-holders: %q is not a holder number", part)
		}
		h, err := l.Holder(n)
		if err != nil {
			return nil, err
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// renameFile is os.Rename; tests replace it to simulate failures.
var renameFile = os.Rename

// randomSuffix returns a short random string for temporary file names.
func randomSuffix() string {
	b := make([]byte, 4)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// listFlag collects a flag that may be given several times.
type listFlag []string

func (f *listFlag) String() string     { return strings.Join(*f, ", ") }
func (f *listFlag) Set(v string) error { *f = append(*f, v); return nil }

func cmdReshare(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("reshare", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	keyPath := keyFlag(fs)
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
	l, err := loadLedger(*ledgerPath, *keyPath)
	if err != nil {
		return err
	}
	if err := checkNotStale(l); err != nil {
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
	if err := checkAgainstLedger(*ledgerPath, *keyPath, secret, first); err != nil {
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
	oldVerify, err := kit.VerifyKey(secret, setID)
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
	newSeed, err := kit.SigningSeed(newSecret, setID)
	if err != nil {
		return err
	}
	newSigner, err := kit.NewSigner(newSeed)
	if err != nil {
		return err
	}
	fp, err := checkin.SecretFingerprint(newSecret, setID)
	if err != nil {
		return err
	}

	// The kits to carry forward: the ledger's kits of this epoch, plus any
	// named with -kit. Each file is checked now: one that exists but can't
	// be read stops the reshare before anything changes.
	type job struct {
		path, id, tmp, backup string
		record                bool // record it (again) in the ledger afterwards
	}
	var jobs []*job
	var missing []string
	have := func(p string) bool {
		for _, j := range jobs {
			if kit.SamePath(j.path, p) {
				return true
			}
		}
		return false
	}
	for _, rec := range l.Kits {
		if rec.Epoch != l.Epoch || have(rec.Path) {
			continue
		}
		h, id, err := kit.Inspect(rec.Path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			missing = append(missing, rec.Path+" (not found)")
			continue
		case err != nil:
			return fmt.Errorf("nothing was changed: %w", err)
		case h.SetID != setID || h.Epoch != l.Epoch:
			missing = append(missing, rec.Path+" (the file there is not a current kit of this set)")
			continue
		}
		jobs = append(jobs, &job{path: rec.Path, id: id, record: id != rec.ID})
	}
	for _, p := range extraKits {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		if have(abs) {
			continue
		}
		h, id, err := kit.Inspect(abs)
		if err != nil {
			return fmt.Errorf("nothing was changed: %w", err)
		}
		if h.SetID != setID || h.Epoch != l.Epoch {
			return fmt.Errorf("nothing was changed: %s is not a kit of set %s, epoch %d", abs, l.SetLabel(), l.Epoch)
		}
		jobs = append(jobs, &job{path: abs, id: id, record: true})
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
		j.tmp, err = kit.RewrapToTemp(j.path, oldKey, oldVerify, newLockKey, newSigner, kit.Header{SetID: setID, Epoch: nextEpoch})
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

	// Commit, all or nothing. Each original kit is first moved aside to a
	// backup name, then its re-wrapped copy takes its place. If any step,
	// or saving the ledger, fails, everything done so far is put back. The
	// backups are deleted only once the ledger is saved.
	var done []*job
	undo := func() (stuck []string) {
		for i := len(done) - 1; i >= 0; i-- {
			j := done[i]
			os.Remove(j.path) // the re-wrapped copy
			if err := renameFile(j.backup, j.path); err != nil {
				stuck = append(stuck, j.backup+" -> "+j.path)
			}
		}
		cleanup()
		os.RemoveAll(*out)
		return stuck
	}
	fail := func(err error) error {
		if stuck := undo(); len(stuck) > 0 {
			return fmt.Errorf("%v. Most changes were undone, but these original kits could not be moved back; "+
				"rename them back yourself: %s", err, strings.Join(stuck, "; "))
		}
		return fmt.Errorf("nothing was changed: %w", err)
	}
	for _, j := range jobs {
		j.backup = j.path + ".pre-reshare-" + randomSuffix()
		if err := renameFile(j.path, j.backup); err != nil {
			return fail(fmt.Errorf("could not move %s aside: %w", j.path, err))
		}
		if err := renameFile(j.tmp, j.path); err != nil {
			if back := renameFile(j.backup, j.path); back != nil {
				done = append(done, j) // let undo try again and report it
			}
			return fail(fmt.Errorf("could not replace %s: %w", j.path, err))
		}
		j.tmp = ""
		done = append(done, j)
	}
	var rewrapped []string
	for _, j := range jobs {
		rewrapped = append(rewrapped, j.path)
	}
	from := l.Epoch
	if err := l.Advance(threshold, keys, labels, fp, newLockKey, newSeed, *reason, rewrapped, now()); err != nil {
		return fail(err)
	}
	for _, j := range jobs {
		if j.record {
			l.RecordKit(j.id, j.path, l.Epoch, now())
		}
	}
	if err := l.Save(*ledgerPath); err != nil {
		return fail(fmt.Errorf("saving the ledger: %w", err))
	}
	// Committed. Remove the pre-reshare copies, which old shares can open.
	var leftover []string
	for _, j := range done {
		os.Chmod(j.backup, 0o600) // a read-only file can't be deleted on Windows
		if err := os.Remove(j.backup); err != nil {
			leftover = append(leftover, j.backup)
		}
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
		fmt.Fprintf(stdout, "  NOT re-wrapped: %s\n", m)
		fmt.Fprintln(stdout, "    Only the old shares can open it. If you find it, delete it or lock its files again.")
	}
	for _, b := range leftover {
		fmt.Fprintf(stdout, "  WARNING: could not delete the pre-reshare copy %s. The old shares open it: delete it yourself.\n", b)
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
	if err := createExclusive(*out, html); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote the check-in page for set %s, share %d of %d, to %s.\n", s.SetLabel(), s.Index, s.Total, *out)
	fmt.Fprintln(stdout, "Hand it over in person; never send it by email or link.")
	return nil
}

func cmdLock(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("lock", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required): gives the lock key and records the kit")
	keyPath := keyFlag(fs)
	out := fs.String("out", "", "kit file to create, such as kit.sckit (required)")
	allowSkipped := fs.Bool("allow-skipped", false, "lock even if some items (links, devices) can't be included")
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
	l, err := loadLedger(*ledgerPath, *keyPath)
	if err != nil {
		return err
	}
	if !l.Encrypted() {
		// A plain ledger could have been swapped for one with someone
		// else's lock key, and nothing would show it.
		return errors.New("this ledger is not encrypted; run encrypt-ledger on it first, then lock with its key")
	}
	if err := checkNotStale(l); err != nil {
		return err
	}
	outAbs, err := filepath.Abs(*out)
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
	seed, err := l.SigningSeedBytes()
	if err != nil {
		return err
	}
	signer, err := kit.NewSigner(seed)
	clear(seed)
	if err != nil {
		return err
	}

	// Claim the name first, so nothing else can take it meanwhile. Write to
	// a temporary file and rename it over the placeholder at the end, so a
	// failure never leaves a half-written kit behind.
	placeholder, err := os.OpenFile(outAbs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; choose a new name so nothing is overwritten", *out)
		}
		return err
	}
	placeholder.Close()
	tmp, err := os.CreateTemp(filepath.Dir(outAbs), "."+filepath.Base(outAbs)+".partial-*")
	if err != nil {
		os.Remove(outAbs)
		return err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmp.Name())
			os.Remove(outAbs)
		}
	}()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	w, err := kit.NewWriter(bw, lockKey, kit.Header{SetID: setID, Epoch: l.Epoch}, signer)
	if err != nil {
		return err
	}
	// The kit being written may sit inside a folder being locked: leave it
	// (and its placeholder) out.
	sum, err := kit.WriteArchive(w, inputs, kit.ArchiveOptions{
		Exclude:      []string{tmp.Name(), outAbs},
		AllowSkipped: *allowSkipped,
	})
	if err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := w.WriteSignatureAt(tmp); err != nil { // the signature goes in the header
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), outAbs); err != nil {
		return err
	}
	ok = true

	// Remember the kit, so a reshare can find and re-wrap it.
	var warning string
	if _, id, err := kit.Inspect(outAbs); err != nil {
		warning = err.Error()
	} else {
		l.RecordKit(id, outAbs, l.Epoch, now())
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
	keyPath := keyFlag(fs)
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
		if err := checkAgainstLedger(*ledgerPath, *keyPath, secret, first); err != nil {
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
	keyPath := keyFlag(fs)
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
	l, err := loadLedger(*ledgerPath, *keyPath)
	if err != nil {
		return err
	}
	if err := createExclusive(*out, []byte(l.Calendar(now()))); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote %d check-in reminders to %s. Open it to add them to your calendar.\n", l.Total, *out)
	return nil
}
