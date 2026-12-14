package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"share-checkin/checkin"
	"share-checkin/kit"
	"share-checkin/ledger"
	"share-checkin/page"
	"share-checkin/share"
)

// cmdHandover prepares one folder per holder to hand over in person: the
// holder's page and printable share, copies of every current kit, and a
// plain-language READ-ME-FIRST.txt. With a copy of the kits next to every
// page, whoever needs to recover always knows where the kits are.
func cmdHandover(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("handover", stderr)
	ledgerPath := fs.String("ledger", "", "your ledger file (required)")
	keyPath := keyFlag(fs)
	sharesDir := fs.String("shares", "", "the folder with the current share files and pages (required)")
	out := fs.String("out", "", "new folder for the bundles (required)")
	only := fs.String("holders", "", "only these holder numbers, comma-separated (default: all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for name, v := range map[string]string{"ledger": *ledgerPath, "shares": *sharesDir, "out": *out} {
		if err := requireFlag(fs, name, v); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists; choose a new folder", *out)
	}
	l, err := loadLedger(*ledgerPath, *keyPath)
	if err != nil {
		return err
	}
	if err := checkNotStale(l); err != nil {
		return err
	}

	holders := l.Holders
	if *only != "" {
		if holders, err = holderList(l, *only); err != nil {
			return err
		}
	}

	// Each holder's current share. Every file copied into a bundle must
	// hold it, so an old page from before a reshare can't end up there.
	type bundle struct {
		holder *ledger.Holder
		share  share.Share
		text   []byte
		html   []byte
	}
	var bundles []*bundle
	pagesMissing := false
	for _, h := range holders {
		b, txt, html, err := holderFiles(*sharesDir, h)
		if err != nil {
			return err
		}
		if txt == nil {
			txt = []byte(share.FormatFile(b))
		}
		if html == nil {
			html, err = page.Generate(b)
			if errors.Is(err, page.ErrAssetsMissing) {
				html, pagesMissing = nil, true
			} else if err != nil {
				return err
			}
		}
		bundles = append(bundles, &bundle{holder: h, share: b, text: txt, html: html})
	}

	// The current kits, as found on disk now. A file that is there but
	// can't be read stops the handover: a bundle shouldn't silently lack it.
	type kitCopy struct {
		rec  ledger.KitRecord
		name string
		size int64
	}
	var kits []kitCopy
	type absent struct{ id, what string }
	var absents []absent
	used := map[string]bool{}
	bundled := map[string]bool{} // kit IDs: copies of one kit go in once
	for _, rec := range l.CurrentKits() {
		if bundled[rec.ID] {
			continue
		}
		h, id, err := kit.Inspect(rec.Path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			absents = append(absents, absent{rec.ID, rec.Path + " (not found)"})
			continue
		case err != nil:
			return err
		case id != rec.ID || h.Epoch != l.Epoch:
			absents = append(absents, absent{rec.ID, rec.Path + " (the file there is a different kit now)"})
			continue
		}
		info, err := os.Stat(rec.Path)
		if err != nil {
			return err
		}
		bundled[rec.ID] = true
		kits = append(kits, kitCopy{rec: rec, name: uniqueName(filepath.Base(rec.Path), used), size: info.Size()})
	}
	var notFound []string // only kits of which no copy was found
	for _, a := range absents {
		if !bundled[a.id] {
			notFound = append(notFound, a.what)
		}
	}

	// Write every bundle, or nothing.
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(*out)
		}
	}()
	var kitIDs []string
	for _, k := range kits {
		kitIDs = append(kitIDs, k.rec.ID)
	}
	var folders []string
	for _, b := range bundles {
		dir := filepath.Join(*out, bundleFolder(b.holder))
		if err := os.MkdirAll(filepath.Join(dir, "kits"), 0o700); err != nil {
			return err
		}
		base := filepath.Join(dir, fmt.Sprintf("share-%d", b.holder.Index))
		if err := os.WriteFile(base+".txt", b.text, 0o600); err != nil {
			return err
		}
		if b.html != nil {
			if err := os.WriteFile(base+".html", b.html, 0o600); err != nil {
				return err
			}
		}
		var listed []bundledKit
		for _, k := range kits {
			if err := copyVerified(k.rec.Path, filepath.Join(dir, "kits", k.name)); err != nil {
				return err
			}
			listed = append(listed, bundledKit{name: k.name, locked: k.rec.Locked, size: k.size})
		}
		note := readmeText(l, b.holder, b.html != nil, listed, now())
		if err := os.WriteFile(filepath.Join(dir, "READ-ME-FIRST.txt"), []byte(note), 0o600); err != nil {
			return err
		}
		folders = append(folders, dir)
	}
	ok = true

	for _, b := range bundles {
		if err := l.RecordBundle(b.holder.Index, kitIDs, now()); err != nil {
			return err
		}
	}
	if err := l.Save(*ledgerPath); err != nil {
		return fmt.Errorf("the bundles were made, but the ledger could not record them: %w", err)
	}

	fmt.Fprintln(stdout, banner)
	fmt.Fprintf(stdout, "\nPrepared %d handover bundle(s) for set %s, version %d, in %s:\n", len(bundles), l.SetLabel(), l.Epoch, *out)
	for i, b := range bundles {
		fmt.Fprintf(stdout, "  %s  (holder %d, %s)\n", filepath.Base(folders[i]), b.holder.Index, b.holder.Label)
	}
	fmt.Fprintf(stdout, "Each holds the holder's page and printable share, %d kit(s), and READ-ME-FIRST.txt.\n", len(kits))
	if pagesMissing {
		fmt.Fprintln(stdout, "  Note: this build has no check-in engine, so some bundles have no page (run \"go generate ./page\").")
	}
	for _, p := range notFound {
		fmt.Fprintf(stdout, "  NOT included: %s\n", p)
	}
	fmt.Fprintf(stdout, `
Next steps:
  1. Give each holder their folder in person (a USB stick works well), and
     compare the set label (%s).
  2. Delete %s from this computer afterwards: it holds every holder's share.
  3. When you lock new kits, prepare bundles again so holders' copies stay
     complete. "status" shows which holders are missing which kits.
`, l.SetLabel(), *out)
	return nil
}

// holderFiles reads holder h's share files from dir: share-N.txt and
// share-N.html. Each one there must hold the holder's current share; the
// bytes returned are exactly the bytes checked. A file that isn't there
// comes back nil, and at least one must be.
func holderFiles(dir string, h *ledger.Holder) (s share.Share, txt, html []byte, err error) {
	want, err := hex.DecodeString(h.CheckKey)
	if err != nil {
		return s, nil, nil, err
	}
	found := false
	for _, ext := range []string{".txt", ".html"} {
		p := filepath.Join(dir, fmt.Sprintf("share-%d%s", h.Index, ext))
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return s, nil, nil, err
		}
		got, err := share.ParseFile(string(data))
		if err != nil {
			return s, nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		k, err := checkin.DeriveKey(got)
		if err != nil {
			return s, nil, nil, err
		}
		if subtle.ConstantTimeCompare(k[:], want) != 1 {
			return s, nil, nil, fmt.Errorf("%s is not holder %d's current share (an older version, or another set?)", p, h.Index)
		}
		if ext == ".txt" {
			txt = data
		} else {
			html = data
		}
		s, found = got, true
	}
	if !found {
		return s, nil, nil, fmt.Errorf("no share-%d.txt or share-%d.html for holder %d in %s", h.Index, h.Index, h.Index, dir)
	}
	return s, txt, html, nil
}

// bundleFolder names a holder's folder: "holder-2", plus the label when it
// adds something and makes a safe name.
func bundleFolder(h *ledger.Holder) string {
	name := fmt.Sprintf("holder-%d", h.Index)
	var sb strings.Builder
	dash := false
	for _, r := range h.Label {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			sb.WriteRune(r)
			dash = false
		case !dash && sb.Len() > 0:
			sb.WriteByte('-')
			dash = true
		}
	}
	slug := strings.Trim(sb.String(), "-")
	if len(slug) > 40 {
		slug = strings.Trim(slug[:40], "-")
	}
	if slug == "" || strings.EqualFold(slug, fmt.Sprintf("Holder-%d", h.Index)) || !kit.PortableName(name+"-"+slug) {
		return name
	}
	return name + "-" + slug
}

// uniqueName returns name, or name with a number added if it is taken.
func uniqueName(name string, used map[string]bool) string {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	candidate := name
	for i := 2; used[strings.ToLower(candidate)]; i++ {
		candidate = fmt.Sprintf("%s-%d%s", stem, i, ext)
	}
	used[strings.ToLower(candidate)] = true
	return candidate
}

// copyVerified copies src to a new file dst and checks the copy's SHA-256
// against the original's.
func copyVerified(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(out, io.TeeReader(in, h)); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	check, err := os.Open(dst)
	if err != nil {
		return err
	}
	defer check.Close()
	h2 := sha256.New()
	if _, err := io.Copy(h2, check); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), h2.Sum(nil)) {
		return fmt.Errorf("the copy of %s does not match the original", src)
	}
	return nil
}

type bundledKit struct {
	name   string
	locked time.Time
	size   int64
}

// readmeText is the plain-language note in every bundle, written for the
// holder and for whoever might one day need to recover the files.
func readmeText(l *ledger.Ledger, h *ledger.Holder, hasPage bool, kits []bundledKit, at time.Time) string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	p("SHARE-CHECKIN: YOUR SHARE AND A COPY OF THE LOCKED FILES\n")
	p("(proof of concept: do not use for real secrets)\n\n")
	p("Set %s, version %d. You are holder %d of %d (%s).\n", l.SetLabel(), l.Epoch, h.Index, l.Total, h.Label)
	p("Any %d of the %d holders together can open the locked files. No one can do it alone.\n\n", l.Threshold, l.Total)

	row := func(name, desc string) { p("  %-20s%s\n", name, desc) }
	p("WHAT IS IN THIS FOLDER\n")
	if hasPage {
		row(fmt.Sprintf("share-%d.html", h.Index), "Your page. Open it in any web browser; it works offline.")
	}
	row(fmt.Sprintf("share-%d.txt", h.Index), "A printable copy of your share, in case the page is lost.")
	if len(kits) == 0 {
		row("kits", "Empty for now. When files are locked, you'll get an updated folder.")
	} else {
		row("kits", "Copies of the locked files, as of "+at.Local().Format("2006-01-02")+":")
		for _, k := range kits {
			row("", fmt.Sprintf("  %s  (locked %s, %s)", k.name, k.locked.Local().Format("2006-01-02"), size(k.size)))
		}
	}
	row("READ-ME-FIRST.txt", "This note.")
	p("\n")

	p("KEEP IT SAFE\n")
	p("  - Keep this folder somewhere safe, for example on a USB stick kept at home.\n")
	p("  - Never send these files to anyone, upload them, or type the share into a website.\n")
	p("    The locked files are useless on their own, but your share is not.\n")
	p("  - If you are given a newer version (a higher version number), replace this\n")
	p("    whole folder with the new one and destroy this one.\n\n")

	p("CHECK-INS\n")
	p("  Every so often, the person who gave you this folder may ask for a check-in:\n")
	p("  open your page, type in the 10-digit number they give you, and read back the\n")
	p("  6-digit code it shows. A check-in never asks for anything else, and never\n")
	p("  comes with a link or a file.\n\n")

	p("IF THE FILES MUST BE OPENED\n")
	p("  Only when the locked files really need to be opened, for example by family:\n")
	p("  1. Bring together the folders (or printed shares) of %d holders.\n", l.Threshold)
	p("  2. Open one holder's page and expand \"Recover the locked files\".\n")
	p("  3. Choose a kit from the kits folder, add the other holders' pages, and\n")
	p("     press Unlock. Then download the files.\n")
	p("  Nothing is sent anywhere: everything happens on the computer you use.\n")
	return b.String()
}
