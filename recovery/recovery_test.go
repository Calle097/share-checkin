package recovery

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"testing"

	"share-checkin/kit"
	"share-checkin/shamir"
	"share-checkin/share"
)

// set makes a fresh k-of-n split and a kit holding payload, and returns the
// shares, the kit and the set's public lock key.
func set(t *testing.T, k, n int, payload []byte) ([]share.Share, []byte, []byte) {
	t.Helper()
	secret := make([]byte, 32)
	rand.Read(secret)
	var id [share.SetIDSize]byte
	rand.Read(id[:])
	parts, err := shamir.Split(secret, n, k)
	if err != nil {
		t.Fatal(err)
	}
	var shares []share.Share
	for _, p := range parts {
		s := share.Share{SetID: id, Epoch: 1, Threshold: byte(k), Total: byte(n), Index: p.X}
		copy(s.Value[:], p.Y)
		shares = append(shares, s)
	}
	lockKey, err := kit.LockKey(secret, id)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := kit.SigningSeed(secret, id)
	signer, err := kit.NewSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	kitBytes, err := kit.Seal(payload, lockKey, kit.Header{SetID: id, Epoch: 1}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return shares, kitBytes, lockKey
}

// anySigner returns a signing key unrelated to any set.
func anySigner(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestUnlock(t *testing.T) {
	payload := []byte("the archive bytes")
	shares, kitBytes, _ := set(t, 3, 5, payload)
	for _, pick := range [][]int{{0, 1, 2}, {4, 2, 0}, {1, 2, 3, 4}, {0, 1, 2, 3, 4}} {
		var given []share.Share
		for _, i := range pick {
			given = append(given, shares[i])
		}
		got, err := Unlock(bytes.NewReader(kitBytes), given)
		if err != nil {
			t.Fatalf("shares %v: %v", pick, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("shares %v: wrong contents", pick)
		}
	}
}

func TestUnlockErrors(t *testing.T) {
	shares, kitBytes, lockKey := set(t, 2, 3, []byte("x"))
	other, otherKit, _ := set(t, 2, 3, []byte("y"))
	nextEpoch := shares[1]
	nextEpoch.Epoch = 2

	damaged := bytes.Clone(kitBytes)
	damaged[len(damaged)-1] ^= 1

	// The same set's kit, but labelled as epoch 2 (as after a reshare).
	setID := shares[0].SetID
	v2, _ := kit.Seal(nil, lockKey, kit.Header{SetID: setID, Epoch: 2}, anySigner(t))
	// A forgery: made with the set's public lock key, but not its signing key.
	forged, _ := kit.Seal([]byte("planted"), lockKey, kit.Header{SetID: setID, Epoch: 1}, anySigner(t))

	cases := []struct {
		name   string
		kit    []byte
		shares []share.Share
		want   error
	}{
		{"no shares", kitBytes, nil, ErrTooFewShares},
		{"one share", kitBytes, shares[:1], ErrTooFewShares},
		{"same share twice", kitBytes, []share.Share{shares[0], shares[0]}, ErrDuplicateShare},
		{"two sets mixed", kitBytes, []share.Share{shares[0], other[1]}, ErrMixedShares},
		{"two epochs mixed", kitBytes, []share.Share{shares[0], nextEpoch}, ErrMixedShares},
		{"other set's kit", otherKit, shares[:2], ErrWrongSet},
		{"newer version's kit", v2, shares[:2], ErrWrongVersion},
		{"damaged kit", damaged, shares[:2], kit.ErrDamaged},
		{"forged kit", forged, shares[:2], kit.ErrBadSignature},
		{"not a kit", []byte("hello"), shares[:2], kit.ErrFormat},
	}
	for _, c := range cases {
		if _, err := Unlock(bytes.NewReader(c.kit), c.shares); !errors.Is(err, c.want) {
			t.Errorf("%s: error = %v, want %v", c.name, err, c.want)
		}
	}
}
