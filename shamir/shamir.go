// Package shamir implements Shamir's secret sharing over GF(2^8).
//
// Each byte of the secret gets its own random polynomial of degree k-1 whose
// constant term is that byte. Share i is the value of every polynomial at
// x = i, so any k shares determine the polynomials (and the secret) and any
// k-1 shares reveal nothing about it.
//
// Shares carry no integrity protection: combining wrong or too few shares
// silently gives a wrong secret. Callers must check the result, for example
// against a stored fingerprint.
package shamir

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Share is one point on the sharing polynomials. X is the x-coordinate
// (1 to 255, never 0, which would be the secret itself) and Y holds one byte
// per byte of the secret.
type Share struct {
	X byte
	Y []byte
}

var (
	// ErrEmptySecret is returned when splitting an empty secret.
	ErrEmptySecret = errors.New("shamir: secret is empty")
	// ErrBadThreshold is returned when k and n are out of range.
	ErrBadThreshold = errors.New("shamir: need 2 <= k <= n <= 255")
	// ErrBadShares is returned when shares can't be combined.
	ErrBadShares = errors.New("shamir: invalid shares")
)

// Split splits secret into n shares, any k of which rebuild it.
// The shares get x-coordinates 1 to n.
func Split(secret []byte, n, k int) ([]Share, error) {
	return split(rand.Reader, secret, n, k)
}

// split is Split with an explicit randomness source, for tests.
func split(random io.Reader, secret []byte, n, k int) ([]Share, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}
	if k < 2 || n < k || n > 255 {
		return nil, fmt.Errorf("%w (got k=%d, n=%d)", ErrBadThreshold, k, n)
	}

	// k-1 random coefficients per secret byte. All coefficients, including
	// the highest, are uniformly random: that is what makes any k-1 shares
	// independent of the secret.
	coeffs := make([]byte, len(secret)*(k-1))
	defer clear(coeffs)
	if _, err := io.ReadFull(random, coeffs); err != nil {
		return nil, fmt.Errorf("shamir: reading randomness: %w", err)
	}

	shares := make([]Share, n)
	for i := range shares {
		x := byte(i + 1)
		y := make([]byte, len(secret))
		for b, s := range secret {
			y[b] = eval(s, coeffs[b*(k-1):(b+1)*(k-1)], x)
		}
		shares[i] = Share{X: x, Y: y}
	}
	return shares, nil
}

// eval returns s + c[0]·x + c[1]·x² + ... at x, using Horner's rule.
func eval(s byte, c []byte, x byte) byte {
	var acc byte
	for i := len(c) - 1; i >= 0; i-- {
		acc = mul(acc, x) ^ c[i]
	}
	return mul(acc, x) ^ s
}

// Combine rebuilds the secret from at least k shares by Lagrange
// interpolation at x = 0. Given fewer than k shares it returns a wrong secret
// without an error (it can't tell), so callers must verify the result.
func Combine(shares []Share) ([]byte, error) {
	return Interpolate(shares, 0)
}

// Interpolate evaluates the sharing polynomials at x from at least k
// shares: at x = 0 that is the secret, and at x = i it is share i. So k
// shares also determine every other share of the set. Like Combine, it
// can't tell when it is given too few shares.
func Interpolate(shares []Share, x byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, fmt.Errorf("%w: need at least 2 shares, got %d", ErrBadShares, len(shares))
	}
	size := len(shares[0].Y)
	if size == 0 {
		return nil, fmt.Errorf("%w: share is empty", ErrBadShares)
	}
	var seen [256]bool
	for _, s := range shares {
		switch {
		case s.X == 0:
			return nil, fmt.Errorf("%w: x-coordinate 0 is not allowed", ErrBadShares)
		case seen[s.X]:
			return nil, fmt.Errorf("%w: share %d given twice", ErrBadShares, s.X)
		case len(s.Y) != size:
			return nil, fmt.Errorf("%w: shares have different lengths", ErrBadShares)
		}
		seen[s.X] = true
	}

	out := make([]byte, size)
	for i, si := range shares {
		// Lagrange basis polynomial for share i, evaluated at x:
		// the product over j != i of (x - x_j) / (x_i - x_j). In GF(2^8),
		// subtraction is XOR.
		basis := byte(1)
		for j, sj := range shares {
			if i != j {
				basis = mul(basis, mul(x^sj.X, inv(si.X^sj.X)))
			}
		}
		for b := range out {
			out[b] ^= mul(basis, si.Y[b])
		}
	}
	return out, nil
}
