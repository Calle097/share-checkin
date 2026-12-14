package recovery

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"share-checkin/kit"
	"share-checkin/shamir"
	"share-checkin/share"
)

// set makes a fresh k-of-n split and a kit holding payload.
func set(t *testing.T, k, n int, payload []byte) ([]share.Share, []byte) {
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
	var buf bytes.Buffer
	w, err := kit.NewWriter(&buf, lockKey, kit.Header{SetID: id, Epoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(payload)
	w.Close()
	return shares, buf.Bytes()
}

func TestUnlock(t *testing.T) {
	payload := []byte("the archive bytes")
	shares, kitBytes := set(t, 3, 5, payload)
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
	shares, kitBytes := set(t, 2, 3, []byte("x"))
	other, otherKit := set(t, 2, 3, []byte("y"))
	nextEpoch := shares[1]
	nextEpoch.Epoch = 2

	damaged := bytes.Clone(kitBytes)
	damaged[len(damaged)-1] ^= 1

	// The same set's kit, but labelled as epoch 2 (as after a reshare).
	l, _ := kit.Parse(bytes.NewReader(kitBytes))
	var v2 bytes.Buffer
	lockKey, _ := kit.LockKey(make([]byte, 32), l.Header.SetID)
	w, _ := kit.NewWriter(&v2, lockKey, kit.Header{SetID: l.Header.SetID, Epoch: 2})
	w.Close()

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
		{"newer version's kit", v2.Bytes(), shares[:2], ErrWrongVersion},
		{"damaged kit", damaged, shares[:2], kit.ErrDamaged},
		{"not a kit", []byte("hello"), shares[:2], kit.ErrFormat},
	}
	for _, c := range cases {
		if _, err := Unlock(bytes.NewReader(c.kit), c.shares); !errors.Is(err, c.want) {
			t.Errorf("%s: error = %v, want %v", c.name, err, c.want)
		}
	}
}
