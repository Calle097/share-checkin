package kit

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"share-checkin/share"
)

type keys struct {
	secret []byte
	header Header
	lock   []byte
	unlock hpke.PrivateKey
	signer *mldsa.PrivateKey
	verify *mldsa.PublicKey
}

func newKeys(t *testing.T) keys {
	t.Helper()
	var id [share.SetIDSize]byte
	rand.Read(id[:])
	return keysFor(t, id, 1)
}

// keysFor derives every key of a fresh secret for a set and epoch.
func keysFor(t *testing.T, setID [share.SetIDSize]byte, epoch uint32) keys {
	t.Helper()
	k := keys{secret: make([]byte, 32), header: Header{SetID: setID, Epoch: epoch}}
	rand.Read(k.secret)
	var err error
	if k.lock, err = LockKey(k.secret, setID); err != nil {
		t.Fatal(err)
	}
	if k.unlock, err = UnlockKey(k.secret, setID); err != nil {
		t.Fatal(err)
	}
	seed, err := SigningSeed(k.secret, setID)
	if err != nil {
		t.Fatal(err)
	}
	if k.signer, err = NewSigner(seed); err != nil {
		t.Fatal(err)
	}
	if k.verify, err = VerifyKey(k.secret, setID); err != nil {
		t.Fatal(err)
	}
	return k
}

// testData returns reproducible pseudo-random bytes (test data, not secrets).
func testData(n int, seed uint64) []byte {
	r := mrand.New(mrand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func lock(t *testing.T, k keys, data []byte, writeSize int) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := NewWriter(&out, k.lock, k.header, k.signer)
	if err != nil {
		t.Fatal(err)
	}
	for p := data; len(p) > 0; {
		n := min(writeSize, len(p))
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	b := out.Bytes()
	copy(b[w.sigOffset:], w.sig) // what WriteSignatureAt does for a file
	return b
}

func unlock(kitBytes []byte, k keys) ([]byte, error) {
	l, err := Parse(bytes.NewReader(kitBytes))
	if err != nil {
		return nil, err
	}
	r, err := l.Unlock(k.unlock, k.verify)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

var sizes = []int{0, 1, 100, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2 * ChunkSize, 3*ChunkSize + 17}

func TestRoundTrip(t *testing.T) {
	k := newKeys(t)
	for i, size := range sizes {
		data := testData(size, uint64(i))
		for _, ws := range []int{1 << 20, 1000, 7} {
			if size > 3*ChunkSize && ws == 7 {
				continue // slow and adds nothing
			}
			kitBytes := lock(t, k, data, ws)
			chunks := max(1, (size+ChunkSize-1)/ChunkSize)
			if want := headerLen(t, kitBytes) + size + chunks*gcmOverhead; len(kitBytes) != want {
				t.Errorf("size %d: kit is %d bytes, expected %d", size, len(kitBytes), want)
			}
			got, err := unlock(kitBytes, k)
			if err != nil {
				t.Fatalf("size %d, writes of %d: %v", size, ws, err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("size %d, writes of %d: contents differ", size, ws)
			}
		}
	}
}

func headerLen(t *testing.T, kitBytes []byte) int {
	t.Helper()
	l, err := Parse(bytes.NewReader(kitBytes))
	if err != nil {
		t.Fatal(err)
	}
	return int(l.headerLen())
}

// A kit made by someone who has only the public lock key (a forgery) must
// be refused, and so must a kit whose signature was changed.
func TestSignatures(t *testing.T) {
	k := newKeys(t)
	data := testData(2*ChunkSize+9, 5)
	genuine, err := Seal(data, k.lock, k.header, k.signer)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unlock(genuine, k); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("genuine kit: %v", err)
	}

	impostor := newKeys(t)
	forged, err := Seal(data, k.lock, k.header, impostor.signer) // right lock key, wrong signer
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unlock(forged, k); !errors.Is(err, ErrBadSignature) {
		t.Errorf("forged kit: error = %v, want ErrBadSignature", err)
	}

	l, _ := Parse(bytes.NewReader(genuine))
	sigAt := len(l.signed)
	changed := bytes.Clone(genuine)
	changed[sigAt+100] ^= 1
	if _, err := unlock(changed, k); !errors.Is(err, ErrBadSignature) {
		t.Errorf("changed signature: error = %v, want ErrBadSignature", err)
	}

	// A version 1 (unsigned) kit is refused with a clear message.
	v1 := bytes.Clone(genuine)
	v1[len(magic)] = 1
	if _, err := Parse(bytes.NewReader(v1)); !errors.Is(err, ErrFormat) {
		t.Errorf("version 1 kit: error = %v, want ErrFormat", err)
	}

	// The signing seed and verification key come from the secret.
	seed1, _ := SigningSeed(k.secret, k.header.SetID)
	seed2, _ := SigningSeed(k.secret, k.header.SetID)
	if !bytes.Equal(seed1, seed2) {
		t.Error("the signing seed is not deterministic")
	}
	if vk, _ := VerifyKey(k.secret, k.header.SetID); !vk.Equal(k.signer.PublicKey()) {
		t.Error("VerifyKey does not match the signer")
	}
	if _, err := NewWriter(io.Discard, k.lock, k.header, nil); err == nil {
		t.Error("a writer without a signing key was accepted")
	}
}

func TestWriteSignatureAt(t *testing.T) {
	k := newKeys(t)
	path := filepath.Join(t.TempDir(), "k.sckit")
	f, _ := os.Create(path)
	w, err := NewWriter(f, k.lock, k.header, k.signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteSignatureAt(f); err == nil {
		t.Error("a signature was written before Close")
	}
	w.Write([]byte("contents"))
	w.Close()
	if err := w.WriteSignatureAt(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	data, _ := os.ReadFile(path)
	if got, err := unlock(data, k); err != nil || string(got) != "contents" {
		t.Fatalf("kit written to a file: %q, %v", got, err)
	}
}

func TestParseReadsHeader(t *testing.T) {
	k := newKeys(t)
	k.header.Epoch = 7
	l, err := Parse(bytes.NewReader(lock(t, k, []byte("hello"), 100)))
	if err != nil {
		t.Fatal(err)
	}
	if l.Header != k.header {
		t.Fatalf("header = %+v, want %+v", l.Header, k.header)
	}
}

func TestWrongKey(t *testing.T) {
	k, other := newKeys(t), newKeys(t)
	kitBytes := lock(t, k, []byte("private"), 100)
	if _, err := unlock(kitBytes, other); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("error = %v, want ErrWrongKey", err)
	}
}

// Changing any single header byte must stop the kit from opening.
func TestEveryHeaderByteIsProtected(t *testing.T) {
	k := newKeys(t)
	data := testData(1000, 1)
	kitBytes := lock(t, k, data, 1000)
	n := headerLen(t, kitBytes)
	for i := 0; i < n; i++ {
		bad := bytes.Clone(kitBytes)
		bad[i] ^= 0x01
		got, err := unlock(bad, k)
		if err == nil {
			t.Fatalf("changing header byte %d went unnoticed (contents equal: %v)", i, bytes.Equal(got, data))
		}
	}
}

func TestBodyTampering(t *testing.T) {
	k := newKeys(t)
	data := testData(3*ChunkSize+500, 2)
	kitBytes := lock(t, k, data, 1<<20)
	h := headerLen(t, kitBytes)
	chunk := ChunkSize + gcmOverhead

	cases := map[string][]byte{}
	flip := func(pos int) []byte { b := bytes.Clone(kitBytes); b[pos] ^= 0x80; return b }
	cases["first chunk changed"] = flip(h + 10)
	cases["last chunk changed"] = flip(len(kitBytes) - 1)
	cases["cut at a chunk boundary"] = kitBytes[:h+chunk]
	cases["cut inside a chunk"] = kitBytes[:h+chunk+100]
	cases["last chunk missing"] = kitBytes[:h+3*chunk]
	cases["extra bytes appended"] = append(bytes.Clone(kitBytes), 1, 2, 3)
	cases["body removed"] = kitBytes[:h]
	swapped := bytes.Clone(kitBytes)
	copy(swapped[h:h+chunk], kitBytes[h+chunk:h+2*chunk])
	copy(swapped[h+chunk:h+2*chunk], kitBytes[h:h+chunk])
	cases["two chunks swapped"] = swapped

	for name, bad := range cases {
		if _, err := unlock(bad, k); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: error = %v, want ErrDamaged", name, err)
		}
	}
}

// With an exact multiple of the chunk size, the last full chunk is the
// final one; dropping it must be detected.
func TestExactMultipleTruncation(t *testing.T) {
	k := newKeys(t)
	kitBytes := lock(t, k, testData(2*ChunkSize, 3), 1<<20)
	h := headerLen(t, kitBytes)
	if _, err := unlock(kitBytes[:h+ChunkSize+gcmOverhead], k); !errors.Is(err, ErrDamaged) {
		t.Fatalf("error = %v, want ErrDamaged", err)
	}
}

func TestNotAKit(t *testing.T) {
	for name, in := range map[string][]byte{
		"empty":       nil,
		"text":        []byte("hello, this is not a kit at all, just some text that is long enough"),
		"short magic": []byte("SCKI"),
	} {
		if _, err := Parse(bytes.NewReader(in)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: error = %v, want ErrFormat", name, err)
		}
	}
}

func TestLockKey(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, 32)
	var a, b [share.SetIDSize]byte
	b[0] = 1
	k1, _ := LockKey(secret, a)
	k2, _ := LockKey(secret, a)
	k3, _ := LockKey(secret, b)
	if !bytes.Equal(k1, k2) {
		t.Error("lock key is not deterministic")
	}
	if bytes.Equal(k1, k3) {
		t.Error("lock key does not depend on the set ID")
	}
	if _, err := ParseLockKey(k1); err != nil {
		t.Error(err)
	}
	if _, err := ParseLockKey(k1[:100]); err == nil {
		t.Error("truncated lock key accepted")
	}
}

func TestWriterRules(t *testing.T) {
	k := newKeys(t)
	w, err := NewWriter(io.Discard, k.lock, k.header, k.signer)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := w.Write([]byte("x")); err == nil {
		t.Error("write after close accepted")
	}
	if _, err := NewWriter(io.Discard, []byte("not a key"), k.header, k.signer); err == nil {
		t.Error("bad lock key accepted")
	}
}

func TestRewrap(t *testing.T) {
	old := newKeys(t)
	next := keysFor(t, old.header.SetID, 2)
	data := testData(3*ChunkSize+5, 7)
	original := lock(t, old, data, 1<<20)
	dir := t.TempDir()
	path := filepath.Join(dir, "a.sckit")
	os.WriteFile(path, original, 0o600)

	tmp, err := RewrapToTemp(path, old.unlock, old.verify, next.lock, next.signer, next.header)
	if err != nil {
		t.Fatal(err)
	}
	rewrapped, _ := os.ReadFile(tmp)
	if now, _ := os.ReadFile(path); !bytes.Equal(now, original) {
		t.Fatal("the original was changed")
	}
	got, err := unlock(rewrapped, next)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("the new key can't open the re-wrapped kit: %v", err)
	}
	if _, err := unlock(rewrapped, old); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("old key on the re-wrapped kit: error = %v, want ErrWrongKey", err)
	}
	a, _ := Parse(bytes.NewReader(original))
	b, _ := Parse(bytes.NewReader(rewrapped))
	if b.Header != next.header || a.ID() != b.ID() {
		t.Errorf("header %+v, IDs %s and %s", b.Header, a.ID(), b.ID())
	}
	if !bytes.Equal(original[a.headerLen():], rewrapped[b.headerLen():]) {
		t.Error("the encrypted chunks changed")
	}
	// The re-wrapped kit is signed with the new key, not the old one.
	l, _ := Parse(bytes.NewReader(rewrapped))
	r, _ := l.Unlock(next.unlock, old.verify)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrBadSignature) {
		t.Errorf("re-wrapped kit checked with the old verification key: %v", err)
	}
	os.Remove(tmp)

	// Failures write nothing.
	damaged := bytes.Clone(original)
	damaged[len(damaged)-30] ^= 1
	badPath := filepath.Join(dir, "damaged.sckit")
	os.WriteFile(badPath, damaged, 0o600)
	forged, _ := Seal(data, old.lock, old.header, newKeys(t).signer)
	forgedPath := filepath.Join(dir, "forged.sckit")
	os.WriteFile(forgedPath, forged, 0o600)
	stranger := newKeys(t)
	cases := []struct {
		name string
		path string
		key  keys
		nh   Header
		want error
	}{
		{"damaged kit", badPath, old, next.header, ErrDamaged},
		{"forged kit", forgedPath, old, next.header, ErrBadSignature},
		{"wrong old key", path, next, next.header, ErrWrongKey},
		{"other set", path, old, stranger.header, nil},
	}
	for _, c := range cases {
		_, err := RewrapToTemp(c.path, c.key.unlock, c.key.verify, next.lock, next.signer, c.nh)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: error = %v, want %v", c.name, err, c.want)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

// Each kit uses a fresh data key: locking the same data twice gives
// unrelated ciphertexts.
func TestKitsAreIndependent(t *testing.T) {
	k := newKeys(t)
	data := testData(5000, 4)
	a, b := lock(t, k, data, 1<<20), lock(t, k, data, 1<<20)
	h := headerLen(t, a)
	if bytes.Equal(a[h:], b[h:]) {
		t.Fatal("two kits of the same data have the same body")
	}
}
