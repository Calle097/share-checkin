// Package ledger is the owner's record of a split: one check key per holder,
// open challenges, and when each holder last passed a check-in.
//
// The ledger holds no shares and can't rebuild the secret, but it is private:
// with it, someone could fake passing check-ins and sign kits. It is stored
// encrypted with a separate key file (see crypt.go).
package ledger

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"share-checkin/checkin"
	"share-checkin/share"
)

const (
	// FormatName identifies ledger files.
	FormatName = "share-checkin-ledger"
	// FormatVersion is the ledger file version. Version 2 added the lock key,
	// version 3 the signing seed.
	FormatVersion = 3
	// MaxAttempts is how many wrong codes a challenge allows before it is
	// burned and the holder is marked as failed.
	MaxAttempts = 3
	// ChallengeLifetime is how long an issued challenge stays valid.
	ChallengeLifetime = 14 * 24 * time.Hour
	// DefaultIntervalDays is the default time between check-ins.
	DefaultIntervalDays = 365
	// dueSoonWindow is how early a check-in counts as "due soon".
	dueSoonWindow = 30 * 24 * time.Hour
)

var (
	// ErrNoPending is returned when verifying with no open challenge.
	ErrNoPending = errors.New("ledger: no open challenge for this holder; issue one first")
	// ErrExpired is returned when the open challenge is too old. The
	// challenge is closed; issue a new one.
	ErrExpired = errors.New("ledger: the challenge has expired; issue a new one")
	// ErrUnknownHolder is returned for holder numbers not in the ledger.
	ErrUnknownHolder = errors.New("ledger: no such holder")
	// ErrInvalid is returned for ledger files that fail to load.
	ErrInvalid = errors.New("ledger: invalid ledger")
)

// Ledger is the owner's record of one split.
type Ledger struct {
	Format       string         `json:"format"`
	Version      int            `json:"version"`
	SetID        string         `json:"setId"`
	Epoch        uint32         `json:"epoch"`
	Threshold    int            `json:"threshold"`
	Total        int            `json:"total"`
	IntervalDays int            `json:"intervalDays"`
	SecretCheck  string         `json:"secretFingerprint"`
	LockKey      string         `json:"lockKey"`     // public; lets anyone with the ledger lock files for this set
	SigningSeed  string         `json:"signingSeed"` // private; signs kits so forgeries can be told apart
	Created      time.Time      `json:"created"`
	EpochStarted time.Time      `json:"epochStarted,omitzero"` // when the current epoch began; Created for epoch 1
	Holders      []*Holder      `json:"holders"`
	Kits         []KitRecord    `json:"kits,omitempty"`
	Retired      []RetiredEpoch `json:"retiredEpochs,omitempty"`

	// Mail holds the owner's mail settings for emailed check-ins. Never the
	// password, which is only given at run time.
	Mail *MailSettings `json:"mail,omitempty"`

	key *Key // when set, Save writes the ledger encrypted with it
}

// MailSettings describes the owner's mail account (see package mailer).
type MailSettings struct {
	From            string `json:"from"`
	Username        string `json:"username,omitempty"`
	SMTP            string `json:"smtp"`
	IMAP            string `json:"imap"`
	SMTPImplicitTLS bool   `json:"smtpImplicitTLS,omitempty"`
}

// SetKey makes Save encrypt the ledger with k, or write it in plain JSON
// when k is nil.
func (l *Ledger) SetKey(k *Key) { l.key = k }

// Encrypted reports whether Save will encrypt the ledger.
func (l *Ledger) Encrypted() bool { return l.key != nil }

// KitRecord remembers a kit locked for this set, so a reshare can find and
// re-wrap it.
type KitRecord struct {
	ID     string    `json:"id"`
	Path   string    `json:"path"`
	Epoch  uint32    `json:"epoch"`
	Locked time.Time `json:"locked"`
}

// RetiredEpoch records an epoch that a reshare replaced.
type RetiredEpoch struct {
	Epoch     uint32    `json:"epoch"`
	Threshold int       `json:"threshold"`
	Holders   []string  `json:"holders"`
	Started   time.Time `json:"started"`
	Retired   time.Time `json:"retired"`
	Reason    string    `json:"reason,omitempty"`
}

// Holder is one share holder.
type Holder struct {
	Index          int        `json:"index"`
	Label          string     `json:"label"`
	CheckKey       string     `json:"checkKey"`
	LastVerified   *time.Time `json:"lastVerified,omitempty"`
	LastFailed     *time.Time `json:"lastFailed,omitempty"`
	Pending        *Pending   `json:"pending,omitempty"`
	UsedChallenges []string   `json:"usedChallenges,omitempty"`
	History        []Event    `json:"history,omitempty"`
	// Email is where emailed check-ins go, if the owner set it.
	Email string `json:"email,omitempty"`
	// BundledKits lists the IDs of the kits included in the holder's most
	// recent handover bundle.
	BundledKits []string   `json:"bundledKits,omitempty"`
	LastBundle  *time.Time `json:"lastBundle,omitempty"`
}

// RecordBundle notes that a handover bundle with the given kits was
// prepared for a holder.
func (l *Ledger) RecordBundle(index int, kitIDs []string, now time.Time) error {
	h, err := l.Holder(index)
	if err != nil {
		return err
	}
	t := now.UTC()
	h.BundledKits = append([]string(nil), kitIDs...)
	h.LastBundle = &t
	h.addEvent(now, fmt.Sprintf("handover bundle prepared with %d kit(s)", len(kitIDs)))
	return nil
}

// CurrentKits returns the kits recorded for the current epoch.
func (l *Ledger) CurrentKits() []KitRecord {
	var out []KitRecord
	for _, k := range l.Kits {
		if k.Epoch == l.Epoch {
			out = append(out, k)
		}
	}
	return out
}

// MissingFromBundles lists, for each current kit, the holders whose latest
// handover bundle doesn't include it. Copies of a kit at several paths share
// its ID, and count once.
func (l *Ledger) MissingFromBundles() map[string][]int {
	missing := map[string][]int{}
	done := map[string]bool{}
	for _, k := range l.CurrentKits() {
		if done[k.ID] {
			continue
		}
		done[k.ID] = true
		for _, h := range l.Holders {
			if !slices.Contains(h.BundledKits, k.ID) {
				missing[k.ID] = append(missing[k.ID], h.Index)
			}
		}
	}
	return missing
}

// Pending is an issued, unanswered challenge.
type Pending struct {
	Challenge string    `json:"challenge"`
	Issued    time.Time `json:"issued"`
	Attempts  int       `json:"attempts"`
	// SentMessageID is the Message-ID of the email that carried the
	// challenge, when it was emailed; replies refer to it.
	SentMessageID string `json:"sentMessageId,omitempty"`
	// SeenReplies lists the Message-IDs of replies already read, so none is
	// used twice.
	SeenReplies []string `json:"seenReplies,omitempty"`
}

// MarkEmailed records that a holder's open challenge was sent by email.
func (l *Ledger) MarkEmailed(index int, messageID string, now time.Time) error {
	h, err := l.Holder(index)
	if err != nil {
		return err
	}
	if h.Pending == nil {
		return ErrNoPending
	}
	h.Pending.SentMessageID = messageID
	h.addEvent(now, "challenge emailed to "+h.Email)
	return nil
}

// ReplySeen reports whether a reply has already been read for a holder's
// open challenge.
func (l *Ledger) ReplySeen(index int, messageID string) bool {
	h, err := l.Holder(index)
	if err != nil || h.Pending == nil {
		return false
	}
	return slices.Contains(h.Pending.SeenReplies, messageID)
}

// MarkReplySeen records that a reply was read, with what came of it.
func (l *Ledger) MarkReplySeen(index int, messageID, outcome string, now time.Time) {
	h, err := l.Holder(index)
	if err != nil {
		return
	}
	if h.Pending != nil {
		h.Pending.SeenReplies = append(h.Pending.SeenReplies, messageID)
	}
	h.addEvent(now, "emailed reply: "+outcome)
}

// Event is one line of a holder's history.
type Event struct {
	Time time.Time `json:"time"`
	What string    `json:"what"`
}

// New creates a ledger for a fresh split. keys[i] and labels[i] belong to
// the holder of share i+1. Empty labels become "Holder 1", "Holder 2", ...
// lockKey is the public key that kits for this set are locked with, and
// signingSeed the seed of the key that signs them.
func New(setID [share.SetIDSize]byte, epoch uint32, threshold int, keys []checkin.Key,
	labels []string, secretFingerprint, lockKey, signingSeed []byte, intervalDays int, now time.Time) (*Ledger, error) {
	if len(labels) != 0 && len(labels) != len(keys) {
		return nil, fmt.Errorf("ledger: %d labels for %d holders", len(labels), len(keys))
	}
	if intervalDays < 1 {
		return nil, fmt.Errorf("ledger: interval must be at least 1 day")
	}
	l := &Ledger{
		Format:       FormatName,
		Version:      FormatVersion,
		SetID:        hex.EncodeToString(setID[:]),
		Epoch:        epoch,
		Threshold:    threshold,
		Total:        len(keys),
		IntervalDays: intervalDays,
		SecretCheck:  hex.EncodeToString(secretFingerprint),
		LockKey:      hex.EncodeToString(lockKey),
		SigningSeed:  hex.EncodeToString(signingSeed),
		Created:      now.UTC(),
	}
	for i, k := range keys {
		label := fmt.Sprintf("Holder %d", i+1)
		if len(labels) != 0 && labels[i] != "" {
			label = labels[i]
		}
		l.Holders = append(l.Holders, &Holder{
			Index:    i + 1,
			Label:    label,
			CheckKey: hex.EncodeToString(k[:]),
			History:  []Event{{now.UTC(), "share created"}},
		})
	}
	if err := l.validate(); err != nil {
		return nil, err
	}
	return l, nil
}

// epochStart returns when the current epoch began.
func (l *Ledger) epochStart() time.Time {
	if l.EpochStarted.IsZero() {
		return l.Created
	}
	return l.EpochStarted
}

// Labels returns the holders' labels in share order.
func (l *Ledger) Labels() []string {
	labels := make([]string, len(l.Holders))
	for i, h := range l.Holders {
		labels[i] = h.Label
	}
	return labels
}

// RecordKit remembers a kit file locked for this set. Records are kept per
// path: a copy of a kit (same ID, another path) gets its own record, and a
// new kit written to a path already recorded replaces that record.
func (l *Ledger) RecordKit(id, path string, epoch uint32, now time.Time) {
	for i := range l.Kits {
		if samePath(l.Kits[i].Path, path) {
			l.Kits[i] = KitRecord{ID: id, Path: path, Epoch: epoch, Locked: now.UTC()}
			return
		}
	}
	l.Kits = append(l.Kits, KitRecord{ID: id, Path: path, Epoch: epoch, Locked: now.UTC()})
}

// samePath reports whether two paths name the same file, ignoring case on
// systems whose file names usually ignore it.
func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// Advance moves the ledger to the next epoch after a reshare: new holders
// with new check keys, a new threshold, fingerprint and lock key. The
// replaced epoch is kept in Retired, and the kit records whose paths are
// listed in rewrapped are marked as belonging to the new epoch. On error the
// ledger is unchanged.
func (l *Ledger) Advance(threshold int, keys []checkin.Key, labels []string,
	secretFingerprint, lockKey, signingSeed []byte, reason string, rewrapped []string, now time.Time) error {
	id, err := l.setID()
	if err != nil {
		return err
	}
	next, err := New(id, l.Epoch+1, threshold, keys, labels, secretFingerprint, lockKey, signingSeed, l.IntervalDays, now)
	if err != nil {
		return err
	}
	retired := RetiredEpoch{
		Epoch:     l.Epoch,
		Threshold: l.Threshold,
		Holders:   l.Labels(),
		Started:   l.epochStart(),
		Retired:   now.UTC(),
		Reason:    reason,
	}
	next.Created = l.Created
	next.EpochStarted = now.UTC()
	next.Retired = append(append([]RetiredEpoch(nil), l.Retired...), retired)
	next.Kits = append([]KitRecord(nil), l.Kits...)
	for i := range next.Kits {
		for _, p := range rewrapped {
			if samePath(next.Kits[i].Path, p) {
				next.Kits[i].Epoch = next.Epoch
			}
		}
	}
	// Mail settings carry over, and so do the addresses of holders who stay
	// (matched by label).
	next.Mail = l.Mail
	emails := map[string]string{}
	for _, h := range l.Holders {
		if h.Email != "" {
			emails[h.Label] = h.Email
		}
	}
	for _, h := range next.Holders {
		h.Email = emails[h.Label]
	}
	next.key = l.key
	*l = *next
	return nil
}

// SigningSeedBytes returns the seed of the key that signs kits.
func (l *Ledger) SigningSeedBytes() ([]byte, error) {
	b, err := hex.DecodeString(l.SigningSeed)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%w: bad signing seed", ErrInvalid)
	}
	return b, nil
}

// LockKeyBytes returns the stored public lock key.
func (l *Ledger) LockKeyBytes() ([]byte, error) {
	b, err := hex.DecodeString(l.LockKey)
	if err != nil || len(b) == 0 {
		return nil, fmt.Errorf("%w: bad lock key", ErrInvalid)
	}
	return b, nil
}

// SetIDBytes returns the set ID.
func (l *Ledger) SetIDBytes() ([share.SetIDSize]byte, error) {
	return l.setID()
}

// SetLabel returns the short set label people compare, such as "3F9A-1C2E".
func (l *Ledger) SetLabel() string {
	id, _ := l.setID()
	return share.SetLabel(id)
}

// Holder returns the holder with the given share number.
func (l *Ledger) Holder(index int) (*Holder, error) {
	for _, h := range l.Holders {
		if h.Index == index {
			return h, nil
		}
	}
	return nil, fmt.Errorf("%w: %d (this set has holders 1 to %d)", ErrUnknownHolder, index, l.Total)
}

// newChallenge is replaceable in tests.
var newChallenge = checkin.NewChallenge

// IssueChallenge opens a fresh challenge for a holder and returns it.
// A challenge is never reused for the same holder, and any earlier open
// challenge for that holder stops working.
func (l *Ledger) IssueChallenge(index int, now time.Time) (string, error) {
	c, err := l.PrepareChallenge(index)
	if err != nil {
		return "", err
	}
	return c, l.OpenChallenge(index, c, now)
}

// PrepareChallenge picks a fresh challenge for a holder, never one used
// before, without opening it: nothing in the ledger changes. Use it when the
// challenge must be delivered (emailed) before it replaces any open one,
// then call OpenChallenge.
func (l *Ledger) PrepareChallenge(index int) (string, error) {
	h, err := l.Holder(index)
	if err != nil {
		return "", err
	}
	for {
		c, err := newChallenge()
		if err != nil {
			return "", err
		}
		if !slices.Contains(h.UsedChallenges, c) {
			return c, nil
		}
	}
}

// OpenChallenge makes a prepared challenge the holder's open one, replacing
// any earlier open challenge.
func (l *Ledger) OpenChallenge(index int, c string, now time.Time) error {
	h, err := l.Holder(index)
	if err != nil {
		return err
	}
	if slices.Contains(h.UsedChallenges, c) {
		return fmt.Errorf("ledger: challenge already used for holder %d", index)
	}
	if h.Pending != nil {
		h.addEvent(now, "earlier challenge replaced before it was answered")
	}
	h.Pending = &Pending{Challenge: c, Issued: now.UTC()}
	h.UsedChallenges = append(h.UsedChallenges, c)
	h.addEvent(now, "challenge issued")
	return nil
}

// ErrMalformedCode is returned for a code that isn't six digits. It is
// treated as a typo: no attempt is used.
var ErrMalformedCode = errors.New("ledger: a check-in code has exactly 6 digits; no attempt was used")

// Outcome is the result of checking a code.
type Outcome int

const (
	// Verified means the code was right.
	Verified Outcome = iota
	// WrongCode means the code was wrong but attempts remain.
	WrongCode
	// Failed means the last attempt was used up; the holder is marked as
	// failed until they pass a new check-in.
	Failed
)

// Result reports what happened to a code.
type Result struct {
	Outcome      Outcome
	AttemptsLeft int
}

// Verify checks a holder's code against their open challenge and records
// the result. Save the ledger afterwards, also after wrong codes, so the
// attempt count persists.
func (l *Ledger) Verify(index int, code string, now time.Time) (Result, error) {
	h, err := l.Holder(index)
	if err != nil {
		return Result{}, err
	}
	if h.Pending == nil {
		return Result{}, ErrNoPending
	}
	if now.Sub(h.Pending.Issued) > ChallengeLifetime {
		h.Pending = nil
		h.addEvent(now, "challenge expired unanswered")
		return Result{}, ErrExpired
	}
	if !wellFormedCode(code) {
		return Result{}, ErrMalformedCode
	}
	key, err := h.key()
	if err != nil {
		return Result{}, err
	}
	ctx, err := l.context(h.Index)
	if err != nil {
		return Result{}, err
	}
	ok, err := checkin.Verify(key, ctx, h.Pending.Challenge, code)
	if err != nil {
		return Result{}, err
	}
	if ok {
		t := now.UTC()
		h.LastVerified = &t
		h.Pending = nil
		h.addEvent(now, "check-in passed")
		return Result{Outcome: Verified}, nil
	}
	h.Pending.Attempts++
	if h.Pending.Attempts >= MaxAttempts {
		t := now.UTC()
		h.LastFailed = &t
		h.Pending = nil
		h.addEvent(now, fmt.Sprintf("check-in failed: %d wrong codes", MaxAttempts))
		return Result{Outcome: Failed}, nil
	}
	h.addEvent(now, "wrong code")
	return Result{Outcome: WrongCode, AttemptsLeft: MaxAttempts - h.Pending.Attempts}, nil
}

// wellFormedCode reports whether code is six digits, allowing spaces or
// dashes between them, as checkin.Verify accepts.
func wellFormedCode(code string) bool {
	n := 0
	for _, r := range strings.TrimSpace(code) {
		switch {
		case r >= '0' && r <= '9':
			n++
		case r == ' ' || r == '-':
		default:
			return false
		}
	}
	return n == checkin.ResponseDigits
}

// State is a holder's check-in state.
type State string

// Holder states, from best to worst.
const (
	StateOK      State = "ok"
	StateDueSoon State = "due soon"
	StateOverdue State = "overdue"
	StateNever   State = "never checked"
	StateFailed  State = "failed"
)

// HolderStatus is one holder's line in a status report.
type HolderStatus struct {
	Index        int
	Label        string
	State        State
	LastVerified *time.Time
	NextDue      time.Time
	Pending      bool // a challenge is open (and not expired)
	Emailed      bool // the open challenge went out by email
	Expired      bool // a challenge was issued but expired unanswered
}

// Report is the status of a whole split.
type Report struct {
	Holders []HolderStatus
	// Current counts holders who passed a check-in within the interval.
	Current   int
	Threshold int
	Total     int
}

// Healthy reports whether enough holders are current to rebuild the secret.
func (r Report) Healthy() bool { return r.Current >= r.Threshold }

// Status reports every holder's state at time now.
func (l *Ledger) Status(now time.Time) Report {
	interval := time.Duration(l.IntervalDays) * 24 * time.Hour
	r := Report{Threshold: l.Threshold, Total: l.Total}
	for _, h := range l.Holders {
		st := HolderStatus{Index: h.Index, Label: h.Label, LastVerified: h.LastVerified}
		if p := h.Pending; p != nil {
			if now.Sub(p.Issued) > ChallengeLifetime {
				st.Expired = true
			} else {
				st.Pending, st.Emailed = true, p.SentMessageID != ""
			}
		}
		switch {
		case h.LastFailed != nil && (h.LastVerified == nil || h.LastFailed.After(*h.LastVerified)):
			st.State, st.NextDue = StateFailed, *h.LastFailed
		case h.LastVerified == nil:
			st.State, st.NextDue = StateNever, l.epochStart()
		default:
			st.NextDue = h.LastVerified.Add(interval)
			switch {
			case now.After(st.NextDue):
				st.State = StateOverdue
			case now.After(st.NextDue.Add(-dueSoonWindow)):
				st.State = StateDueSoon
			default:
				st.State = StateOK
			}
		}
		if st.State == StateOK || st.State == StateDueSoon {
			r.Current++
		}
		r.Holders = append(r.Holders, st)
	}
	return r
}

// Save writes the ledger atomically: to a temporary file in the same
// folder, then renamed over the old one.
//
// If the ledger has a key (see SetKey), it is written encrypted.
func (l *Ledger) Save(path string) error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if l.key != nil {
		sealed, err := sealLedger(data, l.key, l.SetLabel())
		clear(data)
		if err != nil {
			return err
		}
		data = sealed
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ledger-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load reads and validates a ledger file.
// An encrypted ledger needs its key: use LoadWithKey.
func Load(path string) (*Ledger, error) {
	return LoadWithKey(path, nil)
}

// LoadWithKey reads and validates a ledger file, decrypting it with key if
// it is encrypted. A loaded encrypted ledger keeps its key, so Save writes
// it encrypted again.
//
// A plain (unencrypted) ledger loads only when no key is given. If a key is
// given and the file is plain, ErrPlainWithKey is returned: the owner
// expects an encrypted ledger, so a plain one may have been put in its
// place by someone who can write the file but doesn't have the key.
func LoadWithKey(path string, key *Key) (*Ledger, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	encrypted := probe.Format == encryptedFormat
	if encrypted {
		if data, err = openLedger(data, key); err != nil {
			return nil, err
		}
		defer clear(data)
	} else if key != nil {
		return nil, ErrPlainWithKey
	}
	var l Ledger
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := l.validate(); err != nil {
		return nil, err
	}
	if encrypted {
		l.key = key
	}
	return &l, nil
}

// MatchesSecret reports whether a rebuilt secret matches the ledger's
// fingerprint.
func (l *Ledger) MatchesSecret(secret []byte) (bool, error) {
	id, err := l.setID()
	if err != nil {
		return false, err
	}
	fp, err := checkin.SecretFingerprint(secret, id)
	if err != nil {
		return false, err
	}
	want, err := hex.DecodeString(l.SecretCheck)
	if err != nil {
		return false, fmt.Errorf("%w: bad fingerprint", ErrInvalid)
	}
	return subtle.ConstantTimeCompare(fp, want) == 1, nil
}

func (l *Ledger) validate() error {
	if l.Format != FormatName {
		return fmt.Errorf("%w: not a share-checkin ledger", ErrInvalid)
	}
	if l.Version == 1 || l.Version == 2 {
		return fmt.Errorf("%w: made by an earlier version of this proof of concept (it can't sign kits); "+
			"make a new one from k shares with rebuild-ledger", ErrInvalid)
	}
	if l.Version != FormatVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrInvalid, l.Version)
	}
	if _, err := l.LockKeyBytes(); err != nil {
		return err
	}
	if _, err := l.SigningSeedBytes(); err != nil {
		return err
	}
	if _, err := l.setID(); err != nil {
		return err
	}
	switch {
	case l.Epoch < 1:
		return fmt.Errorf("%w: epoch must be at least 1", ErrInvalid)
	case l.Threshold < 2 || l.Total < l.Threshold || l.Total > 255:
		return fmt.Errorf("%w: need 2 <= threshold <= total <= 255", ErrInvalid)
	case len(l.Holders) != l.Total:
		return fmt.Errorf("%w: %d holders listed, total is %d", ErrInvalid, len(l.Holders), l.Total)
	case l.IntervalDays < 1:
		return fmt.Errorf("%w: interval must be at least 1 day", ErrInvalid)
	}
	if fp, err := hex.DecodeString(l.SecretCheck); err != nil || len(fp) != checkin.FingerprintSize {
		return fmt.Errorf("%w: bad secret fingerprint", ErrInvalid)
	}
	seen := map[int]bool{}
	for _, h := range l.Holders {
		if h == nil || h.Index < 1 || h.Index > l.Total || seen[h.Index] {
			return fmt.Errorf("%w: holder numbers must be 1 to %d, each once", ErrInvalid, l.Total)
		}
		seen[h.Index] = true
		if _, err := h.key(); err != nil {
			return err
		}
	}
	return nil
}

func (l *Ledger) setID() ([share.SetIDSize]byte, error) {
	var id [share.SetIDSize]byte
	b, err := hex.DecodeString(l.SetID)
	if err != nil || len(b) != share.SetIDSize {
		return id, fmt.Errorf("%w: bad set ID", ErrInvalid)
	}
	copy(id[:], b)
	return id, nil
}

func (l *Ledger) context(index int) (checkin.Context, error) {
	id, err := l.setID()
	if err != nil {
		return checkin.Context{}, err
	}
	return checkin.Context{SetID: id, Epoch: l.Epoch, Index: byte(index)}, nil
}

func (h *Holder) key() (checkin.Key, error) {
	var k checkin.Key
	b, err := hex.DecodeString(h.CheckKey)
	if err != nil || len(b) != checkin.KeySize {
		return k, fmt.Errorf("%w: bad check key for holder %d", ErrInvalid, h.Index)
	}
	copy(k[:], b)
	return k, nil
}

func (h *Holder) addEvent(now time.Time, what string) {
	h.History = append(h.History, Event{Time: now.UTC(), What: what})
}
