package kit

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// ErrUnsafeArchive is returned for archives that could be harmful or can't
// be extracted on every system.
var ErrUnsafeArchive = errors.New("kit: unsafe or invalid archive")

// Entry is one item in a kit's archive.
type Entry struct {
	Name string
	Size int64
	Dir  bool
}

// CheckArchive checks an archive without extracting it and lists its
// entries. Names must be safe and portable on Windows, macOS and Linux;
// links are refused; and the declared sizes and entry count must be within
// the limits. ExtractArchive also enforces the limits on the bytes it
// actually writes, since declared sizes can lie.
func CheckArchive(data []byte, lim Limits) ([]Entry, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		// Includes zip.ErrInsecurePath for names like ../x.
		return nil, fmt.Errorf("%w: %v", ErrUnsafeArchive, err)
	}
	if len(zr.File) > lim.MaxFiles {
		return nil, fmt.Errorf("%w: %d entries, more than the limit of %d", ErrUnsafeArchive, len(zr.File), lim.MaxFiles)
	}
	var entries []Entry
	var total uint64
	for _, f := range zr.File {
		name := strings.TrimSuffix(f.Name, "/")
		if !PortableName(name) {
			return nil, fmt.Errorf("%w: unsafe name %q", ErrUnsafeArchive, f.Name)
		}
		mode := f.Mode()
		if !mode.IsDir() && !mode.IsRegular() {
			return nil, fmt.Errorf("%w: %q is not a regular file", ErrUnsafeArchive, f.Name)
		}
		total += f.UncompressedSize64
		if total > uint64(lim.MaxBytes) {
			return nil, fmt.Errorf("%w: larger than the limit of %d MB", ErrUnsafeArchive, lim.MaxBytes>>20)
		}
		entries = append(entries, Entry{Name: name, Size: int64(f.UncompressedSize64), Dir: mode.IsDir()})
	}
	return entries, nil
}

// PortableName reports whether a slash-separated path is safe to create on
// Windows, macOS and Linux: relative, without "." or ".." elements, without
// characters Windows forbids (including \ and :, which would mean another
// folder or an alternate data stream), without Windows device names such as
// NUL or COM1, and without elements ending in a dot or space.
func PortableName(name string) bool {
	if name == "" || !fs.ValidPath(name) || name == "." {
		return false
	}
	for elem := range strings.SplitSeq(name, "/") {
		for i := 0; i < len(elem); i++ {
			c := elem[i]
			if c < 0x20 || strings.IndexByte(`\:<>"|?*`, c) >= 0 {
				return false
			}
		}
		if strings.HasSuffix(elem, ".") || strings.HasSuffix(elem, " ") {
			return false
		}
		if windowsDeviceName(elem) {
			return false
		}
	}
	return true
}

func windowsDeviceName(elem string) bool {
	base := strings.ToUpper(elem)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	for _, prefix := range []string{"COM", "LPT"} {
		if rest, ok := strings.CutPrefix(base, prefix); ok {
			// COM0-COM9 and LPT0-LPT9, and the superscript digits ¹ ² ³,
			// which Windows also treats as device numbers.
			switch rest {
			case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
				return true
			}
		}
	}
	return false
}
