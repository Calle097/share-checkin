package checkin

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ChallengeDigits is the length of a challenge: 9 random digits followed by
// a Luhn check digit, so the holder's page can catch typos before answering.
const ChallengeDigits = 10

// ErrBadChallenge is returned for challenges that are malformed or mistyped.
var ErrBadChallenge = errors.New("checkin: invalid challenge")

var billion = big.NewInt(1_000_000_000)

// NewChallenge returns a fresh random challenge (10 digits, no separators).
func NewChallenge() (string, error) {
	n, err := rand.Int(rand.Reader, billion)
	if err != nil {
		return "", fmt.Errorf("checkin: generating challenge: %w", err)
	}
	body := fmt.Sprintf("%09d", n.Int64())
	return body + string(rune('0'+luhnCheckDigit(body))), nil
}

// FormatChallenge groups a challenge for reading aloud, like a phone number:
// "1234567890" -> "123-456-7890".
func FormatChallenge(c string) string {
	if len(c) != ChallengeDigits {
		return c
	}
	return c[:3] + "-" + c[3:6] + "-" + c[6:]
}

// NormalizeChallenge strips spaces and dashes and checks the length, the
// characters and the check digit.
func NormalizeChallenge(input string) (string, error) {
	d := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(input))
	if len(d) != ChallengeDigits {
		return "", fmt.Errorf("%w: expected %d digits", ErrBadChallenge, ChallengeDigits)
	}
	for i := 0; i < len(d); i++ {
		if d[i] < '0' || d[i] > '9' {
			return "", fmt.Errorf("%w: digits only", ErrBadChallenge)
		}
	}
	if luhnCheckDigit(d[:len(d)-1]) != d[len(d)-1]-'0' {
		return "", fmt.Errorf("%w: check digit does not match (probably a typo)", ErrBadChallenge)
	}
	return d, nil
}

// luhnCheckDigit returns the Luhn check digit for a string of decimal
// digits. Luhn catches every single-digit mistake and most swaps of
// neighbouring digits.
func luhnCheckDigit(digits string) byte {
	sum := 0
	double := true // the rightmost payload digit is doubled
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return byte((10 - sum%10) % 10)
}
