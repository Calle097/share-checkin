// Package recovery rebuilds a split secret from shares and opens kits with
// it. The command-line tool and the holder page's engine both use it, so
// recovery works the same way everywhere.
package recovery

import (
	"errors"
	"fmt"
	"io"

	"share-checkin/kit"
	"share-checkin/shamir"
	"share-checkin/share"
)

var (
	// ErrTooFewShares is returned when fewer shares than the threshold are
	// given.
	ErrTooFewShares = errors.New("recovery: not enough shares")
	// ErrMixedShares is returned when shares come from different sets or
	// epochs.
	ErrMixedShares = errors.New("recovery: the shares are from different sets")
	// ErrDuplicateShare is returned when the same share is given twice.
	ErrDuplicateShare = errors.New("recovery: the same share was given twice")
	// ErrWrongSet is returned when the shares belong to a different set than
	// the kit.
	ErrWrongSet = errors.New("recovery: the shares are for a different set than the kit")
	// ErrWrongVersion is returned when the shares and the kit belong to the
	// same set but different epochs, for example old pages and a kit that a
	// reshare has re-wrapped.
	ErrWrongVersion = errors.New("recovery: the shares are a different version of the set than the kit")
	// ErrTooLarge is returned for kits over the proof of concept's size limit.
	ErrTooLarge = errors.New("recovery: the kit is larger than this proof of concept handles")
)

// Secret rebuilds the secret from shares, after checking that they belong
// to one set and epoch, are all different, and are enough. It returns the
// first share for the set's metadata. The caller should clear the secret
// when done.
func Secret(shares []share.Share) ([]byte, share.Share, error) {
	if len(shares) == 0 {
		return nil, share.Share{}, fmt.Errorf("%w: none given", ErrTooFewShares)
	}
	first := shares[0]
	seen := map[byte]bool{}
	parts := make([]shamir.Share, 0, len(shares))
	for _, s := range shares {
		if s.SetID != first.SetID || s.Epoch != first.Epoch {
			return nil, share.Share{}, ErrMixedShares
		}
		if seen[s.Index] {
			return nil, share.Share{}, fmt.Errorf("%w (share %d)", ErrDuplicateShare, s.Index)
		}
		seen[s.Index] = true
		parts = append(parts, shamir.Share{X: s.Index, Y: s.Value[:]})
	}
	if need := int(first.Threshold); len(shares) < need {
		return nil, share.Share{}, fmt.Errorf("%w: this set needs %d, only %d given", ErrTooFewShares, need, len(shares))
	}
	secret, err := shamir.Combine(parts)
	if err != nil {
		return nil, share.Share{}, err
	}
	return secret, first, nil
}

// OpenKit decrypts a kit with an already rebuilt secret and returns the
// archive inside. Everything is verified before it returns, the owner's
// signature included: a damaged, altered or forged kit gives an error,
// never partial contents.
func OpenKit(kitData io.Reader, secret []byte, s share.Share) ([]byte, error) {
	locked, err := kit.Parse(kitData)
	if err != nil {
		return nil, err
	}
	if s.SetID != locked.Header.SetID {
		shareLabel, kitLabel := s.SetLabel(), share.SetLabel(locked.Header.SetID)
		if shareLabel == kitLabel {
			// The short labels are only 4 bytes of the 16-byte set ID.
			return nil, fmt.Errorf("%w: the shares and the kit are for two different sets that happen to share the label %s",
				ErrWrongSet, shareLabel)
		}
		return nil, fmt.Errorf("%w: the shares are for set %s, the kit for set %s", ErrWrongSet, shareLabel, kitLabel)
	}
	if s.Epoch != locked.Header.Epoch {
		return nil, fmt.Errorf("%w: the shares are version %d, the kit is version %d; after a reshare, use the newest shares",
			ErrWrongVersion, s.Epoch, locked.Header.Epoch)
	}
	key, err := kit.UnlockKey(secret, s.SetID)
	if err != nil {
		return nil, err
	}
	// The verification key comes from the secret too, so a kit made by
	// anyone without the owner's signing key is refused.
	verify, err := kit.VerifyKey(secret, s.SetID)
	if err != nil {
		return nil, err
	}
	r, err := locked.Unlock(key, verify)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(r, kit.MaxPayloadSize+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if len(data) > kit.MaxPayloadSize {
		clear(data)
		return nil, ErrTooLarge
	}
	return data, nil
}

// Unlock rebuilds the secret from shares and opens the kit with it,
// returning the verified archive. The archive's contents are not yet
// checked; use kit.CheckArchive or kit.ExtractArchive for that.
func Unlock(kitData io.Reader, shares []share.Share) ([]byte, error) {
	secret, first, err := Secret(shares)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return OpenKit(kitData, secret, first)
}
