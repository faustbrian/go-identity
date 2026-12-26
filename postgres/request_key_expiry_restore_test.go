package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// A codec's typed refusal passes through restore as the bare typed value,
// without the codec's wrapping text; anything else is an outage.
func TestRestoreRequestKeyExpiryPassesBareTypedRefusals(t *testing.T) {
	for name, row := range map[string]struct {
		returned error
		check    func(error) bool
	}{
		"forbidden": {fmt.Errorf("codec detail: %w", identity.ForbiddenError{}), func(err error) bool {
			return err == error(identity.ForbiddenError{})
		}},
		"invalid input": {fmt.Errorf("codec detail: %w", identity.InvalidInputError{Field: "codec"}), func(err error) bool {
			return err == error(identity.InvalidInputError{Field: "request_key_expiry"})
		}},
		"outage": {errors.New("codec detail"), func(err error) bool {
			return err == error(identity.UnavailableError{})
		}},
	} {
		owner := &requestPreparationParticipant{expiry: func(context.Context, RequestKeyPreparationBinding, []byte) (identity.CommandBinding, time.Time, error) {
			return identity.CommandBinding{}, time.Time{}, row.returned
		}}
		_, _, err := restoreRequestKeyExpiry(context.Background(), owner, RequestKeyPreparationBinding{}, []byte("sealed"))
		if !row.check(err) {
			t.Error(name, "restore did not return the bare classification", err)
		}
	}
}
