package kit

import (
	"bufio"
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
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
// key, the header updated to the new epoch, and a new signature. The old
// lock key can't open the copy.
//
// It first verifies the whole kit, including its signature, with the old
// keys, so a damaged or forged kit is never carried forward. The copy is
// written to a temporary file next to path, whose name is returned; the
// caller renames it over path to commit, or removes it to abandon. The
// original is not touched.
func RewrapToTemp(path string, oldKey hpke.PrivateKey, oldVerify *mldsa.PublicKey,
	newLockKey []byte, newSigner *mldsa.PrivateKey, nh Header) (string, error) {
	pk, err := ParseLockKey(newLockKey)
	if err != nil {
		return "", err
	}
	if oldVerify == nil || newSigner == nil {
		return "", fmt.Errorf("kit: re-wrapping needs the old verification key and the new signing key")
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

	// Verify every chunk and the signature before carrying the kit forward.
	verify, err := l.contents(dk, oldVerify)
	if err != nil {
		return "", err
	}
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
	signed := signedHeader(prefix, wrapped)
	digest := newDigest(signed)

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
	if _, err := bw.Write(append(bytes.Clone(signed), make([]byte, SignatureSize)...)); err != nil {
		return fail(err)
	}
	// Copy the encrypted chunks byte for byte from the original, hashing
	// them for the new signature.
	if _, err := f.Seek(l.headerLen(), io.SeekStart); err != nil {
		return fail(err)
	}
	if _, err := io.Copy(bw, io.TeeReader(f, digest)); err != nil {
		return fail(err)
	}
	if err := bw.Flush(); err != nil {
		return fail(err)
	}
	sig, err := newSigner.Sign(nil, digest.Sum(nil), signOptions())
	if err != nil {
		return fail(fmt.Errorf("kit: signing: %w", err))
	}
	if _, err := tmp.WriteAt(sig, int64(len(signed))); err != nil {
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
