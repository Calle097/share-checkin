package kit

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// MaxArchiveSize caps how much a kit can hold, in this proof of concept,
// because unlocking keeps the whole archive in memory.
const MaxArchiveSize = 256 << 20

// MaxPayloadSize is the most an unlock will read: the archive limit plus
// room for the zip format's own overhead.
const MaxPayloadSize = MaxArchiveSize + 64<<20

// Limits bound what extraction will write, whatever the archive claims.
// Anyone with the lock key can make a kit, so its contents can't be trusted
// to be well-behaved.
type Limits struct {
	MaxBytes int64 // total bytes written
	MaxFiles int   // number of entries
}

// DefaultLimits are the extraction limits used by the command-line tool.
var DefaultLimits = Limits{MaxBytes: 1 << 30, MaxFiles: 100_000}

// Summary describes what was archived or extracted.
type Summary struct {
	Files   int
	Bytes   int64
	Skipped []string // inputs that are not regular files, such as links
}

// WriteArchive writes the given files and folders to w as a zip archive.
// Folders are included with everything inside them, under their own name.
// It only reads its inputs.
func WriteArchive(w io.Writer, paths []string) (Summary, error) {
	type entry struct {
		name string
		path string
		info fs.FileInfo
	}
	var entries []entry
	var sum Summary
	seen := map[string]string{}
	add := func(name, path string, info fs.FileInfo) error {
		if !fs.ValidPath(name) {
			return fmt.Errorf("kit: can't store %q", path)
		}
		key := strings.ToLower(name) // Windows and macOS ignore case
		if other, dup := seen[key]; dup {
			return fmt.Errorf("kit: %s and %s would have the same name in the kit", other, path)
		}
		seen[key] = path
		entries = append(entries, entry{name, path, info})
		sum.Bytes += info.Size()
		return nil
	}

	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return sum, err
		}
		info, err := os.Lstat(abs)
		if err != nil {
			return sum, err
		}
		base := filepath.Base(abs)
		if base == string(filepath.Separator) || base == "." || filepath.VolumeName(abs)+string(filepath.Separator) == abs {
			return sum, fmt.Errorf("kit: can't lock a whole drive: %s", p)
		}
		switch {
		case info.Mode().IsRegular():
			if err := add(base, abs, info); err != nil {
				return sum, err
			}
		case info.IsDir():
			err := filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				if !d.Type().IsRegular() {
					sum.Skipped = append(sum.Skipped, path)
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				rel, err := filepath.Rel(abs, path)
				if err != nil {
					return err
				}
				return add(base+"/"+filepath.ToSlash(rel), path, info)
			})
			if err != nil {
				return sum, err
			}
		default:
			sum.Skipped = append(sum.Skipped, abs)
		}
	}
	if len(entries) == 0 {
		return sum, errors.New("kit: nothing to lock")
	}
	if sum.Bytes > MaxArchiveSize {
		return sum, fmt.Errorf("kit: %d MB is more than this proof of concept handles (%d MB)", sum.Bytes>>20, MaxArchiveSize>>20)
	}

	zw := zip.NewWriter(w)
	for _, e := range entries {
		fh := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: e.info.ModTime()}
		fw, err := zw.CreateHeader(fh)
		if err != nil {
			return sum, err
		}
		f, err := os.Open(e.path)
		if err != nil {
			return sum, err
		}
		n, err := io.Copy(fw, f)
		f.Close()
		if err != nil {
			return sum, fmt.Errorf("kit: reading %s: %w", e.path, err)
		}
		if n != e.info.Size() {
			return sum, fmt.Errorf("kit: %s changed while it was being locked", e.path)
		}
		sum.Files++
	}
	return sum, zw.Close()
}

// ExtractArchive extracts a zip archive into dir, which must not exist yet.
// Files are first written to a temporary folder next to dir, which is
// renamed to dir only if everything succeeds. Names that could escape the
// folder, links and anything over the limits are refused.
func ExtractArchive(data []byte, dir string, lim Limits) (Summary, error) {
	var sum Summary
	if _, err := os.Lstat(dir); err == nil {
		return sum, fmt.Errorf("kit: %s already exists; choose a new folder", dir)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		// Includes zip.ErrInsecurePath for names like ../x or C:\x.
		return sum, fmt.Errorf("kit: unsafe or invalid archive: %w", err)
	}
	if len(zr.File) > lim.MaxFiles {
		return sum, fmt.Errorf("kit: archive has %d entries, more than the limit of %d", len(zr.File), lim.MaxFiles)
	}

	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return sum, err
	}
	tmp, err := os.MkdirTemp(parent, "."+filepath.Base(dir)+".partial-*")
	if err != nil {
		return sum, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()

	for _, f := range zr.File {
		name := strings.TrimSuffix(f.Name, "/")
		local, err := filepath.Localize(name)
		if err != nil {
			return sum, fmt.Errorf("kit: unsafe name in archive: %q", f.Name)
		}
		mode := f.Mode()
		if mode.IsDir() {
			if err := os.MkdirAll(filepath.Join(tmp, local), 0o700); err != nil {
				return sum, err
			}
			continue
		}
		if !mode.IsRegular() {
			return sum, fmt.Errorf("kit: archive entry %q is not a regular file", f.Name)
		}
		target := filepath.Join(tmp, local)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return sum, err
		}
		n, err := extractFile(f, target, lim.MaxBytes-sum.Bytes)
		sum.Bytes += n
		if err != nil {
			return sum, err
		}
		os.Chtimes(target, f.Modified, f.Modified)
		sum.Files++
	}
	if err := os.Rename(tmp, dir); err != nil {
		return sum, err
	}
	ok = true
	return sum, nil
}

func extractFile(f *zip.File, target string, budget int64) (int64, error) {
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, fmt.Errorf("kit: creating %q: %w", f.Name, err)
	}
	defer out.Close()
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	n, err := io.Copy(out, io.LimitReader(rc, budget+1))
	if err != nil {
		return n, fmt.Errorf("kit: extracting %q: %w", f.Name, err)
	}
	if n > budget {
		return n, errors.New("kit: the archive is larger than the extraction limit")
	}
	return n, out.Close()
}
