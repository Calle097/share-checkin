package shamir

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

// A vector worked out by hand: k = 2, secret byte 0x42, random coefficient
// 0x07, so f(x) = 0x42 + 0x07·x. In GF(2^8): 0x07·2 = 0x0e, 0x07·3 = 0x09.
func TestHandWorkedVector(t *testing.T) {
	shares, err := split(bytes.NewReader([]byte{0x07}), []byte{0x42}, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	want := []Share{{1, []byte{0x45}}, {2, []byte{0x4c}}, {3, []byte{0x4b}}}
	for i := range want {
		if shares[i].X != want[i].X || !bytes.Equal(shares[i].Y, want[i].Y) {
			t.Errorf("share %d = %v, want %v", i, shares[i], want[i])
		}
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}, {2, 0}} {
		got, err := Combine([]Share{want[pair[0]], want[pair[1]]})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, []byte{0x42}) {
			t.Errorf("Combine(shares %d and %d) = %x, want 42", pair[0]+1, pair[1]+1, got)
		}
	}
}

// Every subset of at least k shares rebuilds the secret, and every subset of
// exactly k-1 shares (when that is at least 2) does not.
func TestAllSubsets(t *testing.T) {
	for n := 2; n <= 6; n++ {
		for k := 2; k <= n; k++ {
			secret := make([]byte, 32)
			rand.Read(secret)
			shares, err := Split(secret, n, k)
			if err != nil {
				t.Fatal(err)
			}
			for mask := 1; mask < 1<<n; mask++ {
				var subset []Share
				for i := 0; i < n; i++ {
					if mask&(1<<i) != 0 {
						subset = append(subset, shares[i])
					}
				}
				if len(subset) < 2 {
					continue
				}
				got, err := Combine(subset)
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case len(subset) >= k && !bytes.Equal(got, secret):
					t.Errorf("n=%d k=%d: %d shares (mask %b) did not rebuild the secret", n, k, len(subset), mask)
				case len(subset) < k && bytes.Equal(got, secret):
					// Chance of this happening by luck is 2^-256.
					t.Errorf("n=%d k=%d: only %d shares (mask %b) rebuilt the secret", n, k, len(subset), mask)
				}
			}
		}
	}
}

// Any k shares determine every other share.
func TestInterpolateRebuildsOtherShares(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	shares, err := Split(secret, 6, 3)
	if err != nil {
		t.Fatal(err)
	}
	known := []Share{shares[4], shares[0], shares[2]}
	for _, want := range shares {
		got, err := Interpolate(known, want.X)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want.Y) {
			t.Errorf("share %d not rebuilt", want.X)
		}
	}
	// The hand-worked vector: f(x) = 0x42 + 0x07·x, so f(5) = 0x42 ^ 0x07·5.
	got, _ := Interpolate([]Share{{1, []byte{0x45}}, {3, []byte{0x4b}}}, 5)
	if want := 0x42 ^ mul(0x07, 5); got[0] != want {
		t.Errorf("f(5) = %#02x, want %#02x", got[0], want)
	}
}

func TestMaximumShares(t *testing.T) {
	secret := []byte("the largest set: 255 of 255")
	shares, err := Split(secret, 255, 255)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Combine(shares)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("255-of-255 did not round-trip")
	}
}

// chiSquare returns the chi-square statistic of counts against a uniform
// distribution.
func chiSquare(counts []int, total int) float64 {
	expected := float64(total) / float64(len(counts))
	var x float64
	for _, c := range counts {
		d := float64(c) - expected
		x += d * d / expected
	}
	return x
}

// With k = 2, a single share must look uniformly random whatever the secret.
// With k = 3, the same must hold for any two shares together. This is the
// "k-1 shares reveal nothing" property, checked statistically.
func TestFewerThanKSharesLookRandom(t *testing.T) {
	if testing.Short() {
		t.Skip("statistical test")
	}
	random := bufio.NewReaderSize(rand.Reader, 1<<16)
	for _, secret := range []byte{0x00, 0xff} {
		// k = 2: distribution of one share byte. 256 buckets, df = 255.
		counts := make([]int, 256)
		const samples1 = 256 * 200
		for i := 0; i < samples1; i++ {
			shares, err := split(random, []byte{secret}, 2, 2)
			if err != nil {
				t.Fatal(err)
			}
			counts[shares[0].Y[0]]++
		}
		// Mean 255, standard deviation about 22.6: 400 is over 6 deviations.
		if x := chiSquare(counts, samples1); x > 400 {
			t.Errorf("k=2, secret %#02x: one share is not uniform (chi-square %.1f)", secret, x)
		}

		// k = 3: joint distribution of two share bytes. 65536 buckets.
		pairs := make([]int, 65536)
		const samples2 = 65536 * 10
		for i := 0; i < samples2; i++ {
			shares, err := split(random, []byte{secret}, 3, 3)
			if err != nil {
				t.Fatal(err)
			}
			pairs[int(shares[0].Y[0])<<8|int(shares[2].Y[0])]++
		}
		// Mean 65535, standard deviation about 362: 68500 is over 8 deviations.
		if x := chiSquare(pairs, samples2); x > 68500 {
			t.Errorf("k=3, secret %#02x: two shares are not jointly uniform (chi-square %.1f)", secret, x)
		}
	}
}

func TestSplitErrors(t *testing.T) {
	cases := []struct {
		secret []byte
		n, k   int
		want   error
	}{
		{nil, 3, 2, ErrEmptySecret},
		{[]byte{1}, 3, 1, ErrBadThreshold},
		{[]byte{1}, 2, 3, ErrBadThreshold},
		{[]byte{1}, 256, 2, ErrBadThreshold},
	}
	for _, c := range cases {
		if _, err := Split(c.secret, c.n, c.k); !errors.Is(err, c.want) {
			t.Errorf("Split(len %d, n=%d, k=%d) error = %v, want %v", len(c.secret), c.n, c.k, err, c.want)
		}
	}
}

func TestSplitReportsRandomnessFailure(t *testing.T) {
	if _, err := split(bytes.NewReader(nil), []byte{1, 2}, 3, 2); err == nil {
		t.Fatal("expected an error when randomness runs out")
	}
}

func TestCombineErrors(t *testing.T) {
	a := Share{1, []byte{1, 2}}
	cases := map[string][]Share{
		"one share":         {a},
		"duplicate":         {a, {1, []byte{3, 4}}},
		"x is zero":         {a, {0, []byte{3, 4}}},
		"different lengths": {a, {2, []byte{3}}},
		"empty":             {{1, nil}, {2, nil}},
	}
	for name, shares := range cases {
		if _, err := Combine(shares); !errors.Is(err, ErrBadShares) {
			t.Errorf("%s: error = %v, want ErrBadShares", name, err)
		}
	}
}

func FuzzSplitCombine(f *testing.F) {
	f.Add([]byte("secret"), uint8(3), uint8(2))
	f.Add([]byte{0}, uint8(0), uint8(0))
	f.Fuzz(func(t *testing.T, secret []byte, nExtra, kRaw uint8) {
		if len(secret) == 0 || len(secret) > 512 {
			t.Skip()
		}
		k := 2 + int(kRaw)%8
		n := k + int(nExtra)%8
		shares, err := Split(secret, n, k)
		if err != nil {
			t.Fatal(err)
		}
		for _, subset := range [][]Share{shares[:k], shares[n-k:]} {
			got, err := Combine(subset)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, secret) {
				t.Fatalf("n=%d k=%d: round trip failed", n, k)
			}
		}
	})
}

// Combine must never panic, whatever it is given.
func FuzzCombine(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 5, 6})
	f.Fuzz(func(t *testing.T, raw []byte) {
		var shares []Share
		for len(raw) >= 3 {
			shares = append(shares, Share{X: raw[0], Y: raw[1:3]})
			raw = raw[3:]
		}
		Combine(shares)
	})
}
