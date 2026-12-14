package kit

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// makeTree generates a small folder of test files from scratch.
func makeTree(t *testing.T) (root string, files map[string][]byte) {
	t.Helper()
	root = t.TempDir()
	files = map[string][]byte{
		"docs/letter.txt":            []byte("To whoever opens this:\nthe documents are in the scans folder.\n"),
		"docs/scans/document.bin":    testData(200_000, 10),
		"docs/scans/deeper/notes.md": []byte("# Notes\n\n- one\n- two\n"),
		"docs/empty.txt":             {},
		"docs/ünïcode – файл ✓.txt":  []byte("non-ASCII names must survive"),
		"photo.raw":                  testData(3*ChunkSize+11, 11),
	}
	stamp := time.Date(2020, 5, 17, 8, 30, 0, 0, time.UTC)
	for name, data := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(p, stamp, stamp)
	}
	return root, files
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, _ := os.ReadFile(p)
		info, _ := d.Info()
		sum := sha256.Sum256(data)
		out[p] = string(sum[:]) + info.ModTime().String()
		return nil
	})
	return out
}

func TestArchiveRoundTrip(t *testing.T) {
	root, files := makeTree(t)
	before := snapshot(t, root)

	var buf bytes.Buffer
	sum, err := WriteArchive(&buf, []string{filepath.Join(root, "docs"), filepath.Join(root, "photo.raw")})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Files != len(files) {
		t.Errorf("archived %d files, want %d", sum.Files, len(files))
	}

	// The inputs must be exactly as they were.
	after := snapshot(t, root)
	if len(before) != len(after) {
		t.Fatal("files appeared or disappeared during locking")
	}
	for p, v := range before {
		if after[p] != v {
			t.Errorf("%s changed during locking", p)
		}
	}

	out := filepath.Join(t.TempDir(), "restored")
	got, err := ExtractArchive(buf.Bytes(), out, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got.Files != len(files) {
		t.Errorf("extracted %d files, want %d", got.Files, len(files))
	}
	for name, data := range files {
		p := filepath.Join(out, filepath.FromSlash(name))
		restored, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(restored, data) {
			t.Errorf("%s: contents differ", name)
		}
		if info, _ := os.Stat(p); !info.ModTime().Equal(time.Date(2020, 5, 17, 8, 30, 0, 0, time.UTC)) {
			t.Errorf("%s: modification time %v not kept", name, info.ModTime())
		}
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(out), ".*partial*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary folders left behind: %v", leftovers)
	}
}

// The kit being written must not end up inside itself when it is saved in a
// folder that is being locked.
func TestArchiveExclude(t *testing.T) {
	root, files := makeTree(t)
	partial := filepath.Join(root, "docs", ".kit.partial-123")
	os.WriteFile(partial, nil, 0o600)
	exclude := partial
	if runtime.GOOS == "windows" {
		exclude = strings.ToUpper(partial) // Windows ignores case in paths
	}
	var buf bytes.Buffer
	sum, err := WriteArchive(&buf, []string{filepath.Join(root, "docs")}, ArchiveOptions{Exclude: []string{exclude}})
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for name := range files {
		if strings.HasPrefix(name, "docs/") {
			want++
		}
	}
	if sum.Files != want {
		t.Errorf("archived %d files, want %d (the excluded file must be left out)", sum.Files, want)
	}
	if bytes.Contains(buf.Bytes(), []byte(".kit.partial-123")) {
		t.Error("the excluded file is in the archive")
	}
}

// Things that aren't regular files make locking fail, unless allowed.
func TestArchiveRefusesSkippedItems(t *testing.T) {
	root, _ := makeTree(t)
	link := filepath.Join(root, "docs", "link")
	if err := os.Symlink(filepath.Join(root, "photo.raw"), link); err != nil {
		t.Skip("can't create a symbolic link here:", err)
	}
	if _, err := WriteArchive(io.Discard, []string{filepath.Join(root, "docs")}); err == nil || !strings.Contains(err.Error(), "not regular files") {
		t.Fatalf("error = %v, want a refusal", err)
	}
	sum, err := WriteArchive(io.Discard, []string{filepath.Join(root, "docs")}, ArchiveOptions{AllowSkipped: true})
	if err != nil || len(sum.Skipped) != 1 {
		t.Fatalf("with AllowSkipped: %v, skipped %v", err, sum.Skipped)
	}
}

func TestExtractWithTrailingSeparator(t *testing.T) {
	root, _ := makeTree(t)
	var buf bytes.Buffer
	if _, err := WriteArchive(&buf, []string{filepath.Join(root, "photo.raw")}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "restored") + string(filepath.Separator)
	if _, err := ExtractArchive(buf.Bytes(), out, DefaultLimits); err != nil {
		t.Fatalf("extracting into %q: %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(out, "photo.raw")); err != nil {
		t.Error(err)
	}
}

func TestArchiveInputErrors(t *testing.T) {
	root, _ := makeTree(t)
	other, upper := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(other, "photo.raw"), []byte("same name"), 0o600)
	os.WriteFile(filepath.Join(upper, "PHOTO.RAW"), []byte("same name, other case"), 0o600)
	empty := t.TempDir()

	cases := map[string][]string{
		"same name twice":   {filepath.Join(root, "photo.raw"), filepath.Join(other, "photo.raw")},
		"same name by case": {filepath.Join(root, "photo.raw"), filepath.Join(upper, "PHOTO.RAW")},
		"empty folder":      {empty},
		"missing file":      {filepath.Join(root, "nope.txt")},
		"nothing":           {},
	}
	if runtime.GOOS == "windows" {
		cases["whole drive"] = []string{`C:\`}
	} else {
		cases["whole drive"] = []string{"/"}
	}
	for name, inputs := range cases {
		if _, err := WriteArchive(&bytes.Buffer{}, inputs); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// craftZip builds an archive with whatever names and modes a hostile kit
// maker might choose.
func craftZip(t *testing.T, entries []zip.FileHeader, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, fh := range entries {
		w, err := zw.CreateHeader(&fh)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	zw.Close()
	return buf.Bytes()
}

func TestExtractRejectsHostileArchives(t *testing.T) {
	names := []string{"../evil.txt", "a/../../evil.txt", "/evil.txt", "a//../../evil.txt"}
	if runtime.GOOS == "windows" {
		names = append(names, `C:\evil.txt`, `C:/evil.txt`, `a\..\..\evil.txt`, "NUL", "evil.txt:stream")
	}
	for _, name := range names {
		base := t.TempDir()
		out := filepath.Join(base, "sub", "out")
		data := craftZip(t, []zip.FileHeader{{Name: "fine.txt"}, {Name: name}}, "x")
		if _, err := ExtractArchive(data, out, DefaultLimits); err == nil {
			t.Errorf("name %q was accepted", name)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("name %q: output folder exists after a failed extraction", name)
		}
		for _, p := range []string{filepath.Join(base, "evil.txt"), filepath.Join(base, "sub", "evil.txt")} {
			if _, err := os.Stat(p); err == nil {
				t.Errorf("name %q: wrote %s outside the output folder", name, p)
			}
		}
		if leftovers, _ := filepath.Glob(filepath.Join(base, "sub", ".*partial*")); len(leftovers) != 0 {
			t.Errorf("name %q: temporary folder left behind", name)
		}
	}

	link := zip.FileHeader{Name: "link"}
	link.SetMode(fs.ModeSymlink | 0o777)
	if _, err := ExtractArchive(craftZip(t, []zip.FileHeader{link}, "/etc/passwd"), filepath.Join(t.TempDir(), "out"), DefaultLimits); err == nil {
		t.Error("symbolic link entry was accepted")
	}
}

func TestExtractLimits(t *testing.T) {
	big := craftZip(t, []zip.FileHeader{{Name: "big.txt", Method: zip.Deflate}}, strings.Repeat("0", 2<<20))
	if _, err := ExtractArchive(big, filepath.Join(t.TempDir(), "out"), Limits{MaxBytes: 1 << 20, MaxFiles: 10}); err == nil {
		t.Error("2 MB file extracted under a 1 MB limit")
	}
	many := craftZip(t, []zip.FileHeader{{Name: "a"}, {Name: "b"}, {Name: "c"}}, "x")
	if _, err := ExtractArchive(many, filepath.Join(t.TempDir(), "out"), Limits{MaxBytes: 1 << 20, MaxFiles: 2}); err == nil {
		t.Error("3 entries extracted under a limit of 2")
	}
	if _, err := ExtractArchive(many, t.TempDir(), DefaultLimits); err == nil {
		t.Error("extracted into a folder that already exists")
	}
	if _, err := ExtractArchive([]byte("not a zip"), filepath.Join(t.TempDir(), "out"), DefaultLimits); err == nil {
		t.Error("garbage accepted as an archive")
	}
}
