package kit

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"share-checkin/share"
)

// Kit file layout, version 2 (all integers big-endian):
//
//	"SCKIT" | version (1) | set ID (16) | epoch (4) |
//	KEM ID (2) | KDF ID (2) | AEAD ID (2) | chunk size (4) | salt (16) |
//	enc length (2) | enc |
//	wrapped key length (2) | wrapped key |
//	signature algorithm (2) | signature length (2) | signature |
//	chunks...
//
// The data key is sealed with HPKE (info "share-checkin v1 kit") using every
// header byte up to and including enc as additional data, so changing any
// of them makes the kit fail to open. The payload key is
// HKDF-SHA256(data key, salt, "share-checkin v1 payload"). Chunks are
// AES-256-GCM with the nonce = 11-byte chunk counter || final flag (1 on the
// last chunk, 0 otherwise), as in the STREAM construction.
//
// The signature is ML-DSA-65 (context "share-checkin v1 kit") over
// SHA-512("share-checkin v1 kit-digest" || every header byte before the
// signature || every chunk as stored). See sign.go for the keys.
const (
	magic        = "SCKIT"
	Version      = 2
	ChunkSize    = 64 * 1024
	hpkeInfo     = "share-checkin v1 kit"
	payloadLabel = "share-checkin v1 payload"
	saltSize     = 16
	dataKeySize  = 32
	gcmOverhead  = 16
	maxEncSize   = 4096
	maxWrapSize  = 1024
	maxChunks    = 1 << 40
)

var (
	// ErrFormat is returned for files that are not kits, or are damaged in a
	// way that shows before decryption.
	ErrFormat = errors.New("kit: not a valid kit file")
	// ErrWrongKey is returned when the key can't open the kit: the shares are
	// from another set, or the kit has been changed.
	ErrWrongKey = errors.New("kit: these shares can't open this kit, or the kit has been changed")
	// ErrDamaged is returned when the encrypted contents fail to verify:
	// the kit is damaged, truncated or has been tampered with.
	ErrDamaged = errors.New("kit: the kit is damaged, incomplete or has been tampered with")
)

// Header is the public part of a kit: which split it belongs to.
type Header struct {
	SetID [share.SetIDSize]byte
	Epoch uint32
}

// Writer encrypts and signs a kit. The signature belongs in the header,
// which is written first with a placeholder, but it is only known after
// Close. Put it in place with WriteSignatureAt (for a file), or use Seal
// for data held in memory.
type Writer struct {
	dst       io.Writer
	aead      cipher.AEAD
	counter   uint64
	buf       []byte
	closed    bool
	err       error
	digest    hash.Hash
	signer    *mldsa.PrivateKey
	sig       []byte
	sigOffset int64
}

// NewWriter writes a kit header for the given lock key to w, with room for
// the signature, and returns a writer that encrypts everything written to
// it. Close must be called to write the final chunk and sign; it does not
// close w.
func NewWriter(w io.Writer, lockKey []byte, h Header, signer *mldsa.PrivateKey) (*Writer, error) {
	if signer == nil {
		return nil, errors.New("kit: a signing key is required")
	}
	pk, err := ParseLockKey(lockKey)
	if err != nil {
		return nil, err
	}
	dataKey := make([]byte, dataKeySize)
	defer clear(dataKey)
	rand.Read(dataKey)
	salt := make([]byte, saltSize)
	rand.Read(salt)

	enc, sender, err := hpke.NewSender(pk, suiteKDF, suiteAEAD, []byte(hpkeInfo))
	if err != nil {
		return nil, fmt.Errorf("kit: %w", err)
	}
	prefix := headerPrefix(h, salt, enc)
	wrapped, err := sender.Seal(prefix, dataKey)
	if err != nil {
		return nil, fmt.Errorf("kit: %w", err)
	}
	signed := signedHeader(prefix, wrapped)
	if _, err := w.Write(append(bytes.Clone(signed), make([]byte, SignatureSize)...)); err != nil {
		return nil, err
	}
	g, err := payloadCipher(dataKey, salt)
	if err != nil {
		return nil, err
	}
	return &Writer{
		dst:       w,
		aead:      g,
		buf:       make([]byte, 0, ChunkSize+1),
		digest:    newDigest(signed),
		signer:    signer,
		sigOffset: int64(len(signed)),
	}, nil
}

func headerPrefix(h Header, salt, enc []byte) []byte {
	b := []byte(magic)
	b = append(b, Version)
	b = append(b, h.SetID[:]...)
	b = binary.BigEndian.AppendUint32(b, h.Epoch)
	b = binary.BigEndian.AppendUint16(b, suiteKEM.ID())
	b = binary.BigEndian.AppendUint16(b, suiteKDF.ID())
	b = binary.BigEndian.AppendUint16(b, suiteAEAD.ID())
	b = binary.BigEndian.AppendUint32(b, ChunkSize)
	b = append(b, salt...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(enc)))
	return append(b, enc...)
}

// signedHeader is every header byte before the signature itself.
func signedHeader(prefix, wrapped []byte) []byte {
	b := bytes.Clone(prefix)
	b = binary.BigEndian.AppendUint16(b, uint16(len(wrapped)))
	b = append(b, wrapped...)
	b = binary.BigEndian.AppendUint16(b, sigAlgMLDSA65)
	return binary.BigEndian.AppendUint16(b, uint16(SignatureSize))
}

// newDigest starts the hash that the signature covers.
func newDigest(signed []byte) hash.Hash {
	d := sha512.New()
	d.Write([]byte(signDigest))
	d.Write(signed)
	return d
}

func payloadCipher(dataKey, salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, dataKey, salt, payloadLabel, 32)
	if err != nil {
		return nil, fmt.Errorf("kit: %w", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func chunkNonce(counter uint64, final bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[3:11], counter) // 11-byte counter, top 3 bytes 0
	if final {
		n[11] = 1
	}
	return n
}

func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("kit: write after close")
	}
	if w.err != nil {
		return 0, w.err
	}
	n := len(p)
	for len(p) > 0 {
		// Keep up to one byte more than a chunk, so the last chunk is known
		// only at Close and can be marked final.
		take := min(len(p), ChunkSize+1-len(w.buf))
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		if len(w.buf) > ChunkSize {
			if err := w.seal(w.buf[:ChunkSize], false); err != nil {
				return 0, err
			}
			rest := copy(w.buf, w.buf[ChunkSize:])
			w.buf = w.buf[:rest]
		}
	}
	return n, nil
}

func (w *Writer) seal(chunk []byte, final bool) error {
	if w.counter >= maxChunks {
		w.err = errors.New("kit: too much data")
		return w.err
	}
	ct := w.aead.Seal(nil, chunkNonce(w.counter, final), chunk, nil)
	w.counter++
	w.digest.Write(ct)
	if _, err := w.dst.Write(ct); err != nil {
		w.err = err
		return err
	}
	return nil
}

// Close writes the final chunk and signs the kit. It does not close the
// underlying writer.
func (w *Writer) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if w.err != nil {
		return w.err
	}
	err := w.seal(w.buf, true)
	clear(w.buf)
	if err != nil {
		return err
	}
	if w.sig, err = w.signer.Sign(nil, w.digest.Sum(nil), signOptions()); err != nil {
		w.err = fmt.Errorf("kit: signing: %w", err)
	}
	return w.err
}

// WriteSignatureAt writes the signature into its place in the header of a
// kit file written through this Writer. Call it after Close.
func (w *Writer) WriteSignatureAt(f io.WriterAt) error {
	if w.sig == nil {
		return errors.New("kit: the kit is not finished; call Close first")
	}
	_, err := f.WriteAt(w.sig, w.sigOffset)
	return err
}

// Seal locks data held in memory into a complete, signed kit.
func Seal(data, lockKey []byte, h Header, signer *mldsa.PrivateKey) ([]byte, error) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, lockKey, h, signer)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	copy(b[w.sigOffset:], w.sig)
	return b, nil
}

// Locked is a parsed kit whose contents are still encrypted.
type Locked struct {
	Header    Header
	prefix    []byte
	enc       []byte
	wrapped   []byte
	salt      []byte
	signed    []byte
	signature []byte
	body      *bufio.Reader
}

// Parse reads a kit's header from r. The contents stay unread until Unlock.
func Parse(r io.Reader) (*Locked, error) {
	br := bufio.NewReaderSize(r, ChunkSize+gcmOverhead+1)
	fixed := make([]byte, len(magic)+1+share.SetIDSize+4+2+2+2+4+saltSize+2)
	if _, err := io.ReadFull(br, fixed); err != nil {
		return nil, fmt.Errorf("%w: too short", ErrFormat)
	}
	if !bytes.Equal(fixed[:len(magic)], []byte(magic)) {
		return nil, fmt.Errorf("%w: not a share-checkin kit", ErrFormat)
	}
	off := len(magic)
	switch v := fixed[off]; {
	case v == 1:
		return nil, fmt.Errorf("%w: made by an earlier version of this proof of concept (unsigned); lock its files again", ErrFormat)
	case v != Version:
		return nil, fmt.Errorf("%w: unsupported version %d", ErrFormat, v)
	}
	off++
	var l Locked
	copy(l.Header.SetID[:], fixed[off:])
	off += share.SetIDSize
	l.Header.Epoch = binary.BigEndian.Uint32(fixed[off:])
	off += 4
	kemID, kdfID, aeadID := binary.BigEndian.Uint16(fixed[off:]), binary.BigEndian.Uint16(fixed[off+2:]), binary.BigEndian.Uint16(fixed[off+4:])
	off += 6
	if kemID != suiteKEM.ID() || kdfID != suiteKDF.ID() || aeadID != suiteAEAD.ID() {
		return nil, fmt.Errorf("%w: unsupported cipher suite", ErrFormat)
	}
	if cs := binary.BigEndian.Uint32(fixed[off:]); cs != ChunkSize {
		return nil, fmt.Errorf("%w: unsupported chunk size %d", ErrFormat, cs)
	}
	off += 4
	l.salt = bytes.Clone(fixed[off : off+saltSize])
	off += saltSize
	encLen := int(binary.BigEndian.Uint16(fixed[off:]))
	if encLen == 0 || encLen > maxEncSize {
		return nil, fmt.Errorf("%w: bad key encapsulation length", ErrFormat)
	}
	l.enc = make([]byte, encLen)
	if _, err := io.ReadFull(br, l.enc); err != nil {
		return nil, fmt.Errorf("%w: truncated header", ErrFormat)
	}
	l.prefix = append(fixed, l.enc...)

	var wl [2]byte
	if _, err := io.ReadFull(br, wl[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated header", ErrFormat)
	}
	wrapLen := int(binary.BigEndian.Uint16(wl[:]))
	if wrapLen == 0 || wrapLen > maxWrapSize {
		return nil, fmt.Errorf("%w: bad wrapped key length", ErrFormat)
	}
	l.wrapped = make([]byte, wrapLen)
	if _, err := io.ReadFull(br, l.wrapped); err != nil {
		return nil, fmt.Errorf("%w: truncated header", ErrFormat)
	}

	var sf [4]byte
	if _, err := io.ReadFull(br, sf[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated header", ErrFormat)
	}
	if alg, n := binary.BigEndian.Uint16(sf[:]), int(binary.BigEndian.Uint16(sf[2:])); alg != sigAlgMLDSA65 || n != SignatureSize {
		return nil, fmt.Errorf("%w: unsupported signature", ErrFormat)
	}
	l.signature = make([]byte, SignatureSize)
	if _, err := io.ReadFull(br, l.signature); err != nil {
		return nil, fmt.Errorf("%w: truncated header", ErrFormat)
	}
	l.signed = signedHeader(l.prefix, l.wrapped)
	l.body = br
	return &l, nil
}

// ID identifies a kit across re-wraps: it is derived from the kit's random
// salt, which re-wrapping keeps.
func (l *Locked) ID() string {
	return fmt.Sprintf("%x", l.salt[:8])
}

// headerLen is the length of the kit's header in bytes, signature included.
func (l *Locked) headerLen() int64 {
	return int64(len(l.signed) + len(l.signature))
}

// dataKey opens the sealed data key with the unlock key.
func (l *Locked) dataKey(key hpke.PrivateKey) ([]byte, error) {
	rcpt, err := hpke.NewRecipient(l.enc, key, suiteKDF, suiteAEAD, []byte(hpkeInfo))
	if err != nil {
		return nil, ErrWrongKey
	}
	dk, err := rcpt.Open(l.prefix, l.wrapped)
	if err != nil {
		return nil, ErrWrongKey
	}
	return dk, nil
}

// Unlock opens the kit with the unlock key and returns a reader for the
// contents, checking the signature with the verification key. The reader
// returns ErrDamaged or ErrBadSignature if anything fails to verify, and
// the signature can only be checked at the very end, so callers must read
// to the end before trusting anything they read.
func (l *Locked) Unlock(key hpke.PrivateKey, verify *mldsa.PublicKey) (io.Reader, error) {
	if l.body == nil {
		return nil, errors.New("kit: already unlocked")
	}
	if verify == nil {
		return nil, errors.New("kit: a verification key is required")
	}
	dataKey, err := l.dataKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(dataKey)
	r, err := l.contents(dataKey, verify)
	if err != nil {
		return nil, err
	}
	l.body = nil
	return r, nil
}

func (l *Locked) contents(dataKey []byte, verify *mldsa.PublicKey) (*reader, error) {
	g, err := payloadCipher(dataKey, l.salt)
	if err != nil {
		return nil, err
	}
	return &reader{
		src:    l.body,
		aead:   g,
		ct:     make([]byte, ChunkSize+gcmOverhead),
		digest: newDigest(l.signed),
		verify: verify,
		sig:    l.signature,
	}, nil
}

type reader struct {
	src     *bufio.Reader
	aead    cipher.AEAD
	counter uint64
	ct      []byte
	plain   []byte
	done    bool
	err     error
	digest  hash.Hash
	verify  *mldsa.PublicKey
	sig     []byte
	copyTo  io.Writer // if set, receives every chunk exactly as read (used by re-wrapping)
}

func (r *reader) Read(p []byte) (int, error) {
	for len(r.plain) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		r.err = r.next()
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}

func (r *reader) next() error {
	if r.counter >= maxChunks {
		return ErrDamaged
	}
	n, err := io.ReadFull(r.src, r.ct)
	var final bool
	switch {
	case err == io.EOF:
		// No more data, but the previous chunk was not the final one.
		return ErrDamaged
	case err == io.ErrUnexpectedEOF:
		final = true
	case err != nil:
		return err
	default:
		_, peekErr := r.src.Peek(1)
		final = peekErr == io.EOF
	}
	if r.copyTo != nil {
		if _, err := r.copyTo.Write(r.ct[:n]); err != nil {
			return err
		}
	}
	r.digest.Write(r.ct[:n]) // the signature covers the chunks as stored
	plain, openErr := r.aead.Open(r.ct[:0], chunkNonce(r.counter, final), r.ct[:n], nil)
	if openErr != nil {
		return ErrDamaged
	}
	if final && len(plain) == 0 && r.counter > 0 {
		return ErrDamaged // the writer never ends with an empty chunk
	}
	if final {
		if mldsa.Verify(r.verify, r.digest.Sum(nil), r.sig, signOptions()) != nil {
			return ErrBadSignature
		}
	}
	r.counter++
	r.plain = plain
	r.done = final
	return nil
}
