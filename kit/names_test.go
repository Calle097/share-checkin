package kit

import (
	"archive/zip"
	"errors"
	"io/fs"
	"testing"
)

func TestPortableName(t *testing.T) {
	good := []string{
		"a.txt", "folder/file.pdf", "ünïcode – файл ✓.txt", "a b/c d.txt",
		"nulls.txt", "console/x", "COM10", "LPT", ".hidden", "folder/.config",
	}
	bad := []string{
		"", ".", "..", "../x", "a/../x", "/abs", "a//b", "a/", "./a",
		`a\b`, "C:x", "c:/x", "x:stream", "a<b", "a>b", `a"b`, "a|b", "a?b", "a*b",
		"NUL", "nul.txt", "folder/CON", "con.d/x", "COM1", "lpt9.log", "AUX ", "aux.tar.gz",
		"ends.", "ends ", "folder./x", "tab\there", "nl\nhere",
		"CONIN$", "conout$.txt", "COM¹", "lpt³.log", "COM0",
	}
	for _, n := range good {
		if !PortableName(n) {
			t.Errorf("PortableName(%q) = false, want true", n)
		}
	}
	for _, n := range bad {
		if PortableName(n) {
			t.Errorf("PortableName(%q) = true, want false", n)
		}
	}
}

func TestCheckArchive(t *testing.T) {
	good := craftZip(t, []zip.FileHeader{{Name: "docs/"}, {Name: "docs/a.txt"}, {Name: "b.bin"}}, "hello")
	entries, err := CheckArchive(good, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{"docs", 0, true}, {"docs/a.txt", 5, false}, {"b.bin", 5, false}}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, entries[i], want[i])
		}
	}

	// These names are rejected on every system, not just the one the
	// tests run on.
	for _, name := range []string{`a\..\..\evil`, "C:/evil", "NUL", "x:stream", "../evil"} {
		bad := craftZip(t, []zip.FileHeader{{Name: name}}, "x")
		if _, err := CheckArchive(bad, DefaultLimits); !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("name %q: error = %v, want ErrUnsafeArchive", name, err)
		}
	}
	link := zip.FileHeader{Name: "link"}
	link.SetMode(fs.ModeSymlink | 0o777)
	if _, err := CheckArchive(craftZip(t, []zip.FileHeader{link}, "/etc"), DefaultLimits); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("link: error = %v", err)
	}
	if _, err := CheckArchive(good, Limits{MaxBytes: 4, MaxFiles: 10}); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("size limit: error = %v", err)
	}
	if _, err := CheckArchive(good, Limits{MaxBytes: 1 << 20, MaxFiles: 2}); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("count limit: error = %v", err)
	}
	if _, err := CheckArchive([]byte("not a zip"), DefaultLimits); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("garbage: error = %v", err)
	}
}
