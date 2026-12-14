package kit

import (
	"bufio"
	"crypto/hpke"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Inspect reads a kit file's header and returns it with the kit's ID.
func Inspect(path string) (Header, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return Header{}, "", err
	}
	defer f.Close()
	l, err := Parse(f)
	if err != nil {
		return Header{}, "", fmt.Errorf("%s: %w", path, err)
	}
	return l.Header, l.ID(), nil
}

// RewrapToTemp prepares a re-wrapped copy of the kit at path, for a reshare:
// the same encrypted contents, with the data key sealed again to a new lock
// key and the header updated to the new epoch. The old lock key can't open
// the copy.
//
// It first verifies the whole kit with oldKey, so a damaged kit is never
// carried forward. The copy is written to a temporary file next to path,
// whose name is returned; the caller renames it over path to commit, or
// removes it to abandon. The original is not touched.
func RewrapToTemp(path string, oldKey hpke.PrivateKey, newLockKey []byte, nh Header) (string, error) {
	pk, err := ParseLockKey(newLockKey)
	if err != nil {
		return "", err
	}

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	l, err := Parse(f)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if l.Header.SetID != nh.SetID {
		return "", fmt.Errorf("%s: the kit belongs to another set", path)
	}
	dk, err := l.dataKey(oldKey)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	defer clear(dk)

	// Verify every chunk before carrying the kit forward.
	g, err := payloadCipher(dk, l.salt)
	if err != nil {
		return "", err
	}
	verify := &reader{src: l.body, aead: g, ct: make([]byte, ChunkSize+gcmOverhead)}
	if _, err := io.Copy(io.Discard, verify); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}

	// Seal the same data key to the new lock key, under a new header.
	enc, sender, err := hpke.NewSender(pk, suiteKDF, suiteAEAD, []byte(hpkeInfo))
	if err != nil {
		return "", fmt.Errorf("kit: %w", err)
	}
	prefix := headerPrefix(nh, l.salt, enc)
	wrapped, err := sender.Seal(prefix, dk)
	if err != nil {
		return "", fmt.Errorf("kit: %w", err)
	}
	hdr := binary.BigEndian.AppendUint16(prefix, uint16(len(wrapped)))
	hdr = append(hdr, wrapped...)

	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".rewrap-*")
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	bw := bufio.NewWriterSize(tmp, 1<<20)
	if _, err := bw.Write(hdr); err != nil {
		return fail(err)
	}
	// Copy the encrypted chunks byte for byte from the original.
	if _, err := f.Seek(l.headerLen(), io.SeekStart); err != nil {
		return fail(err)
	}
	if _, err := io.Copy(bw, f); err != nil {
		return fail(err)
	}
	if err := bw.Flush(); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}
