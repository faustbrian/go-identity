package passwordpostgres

import (
	"errors"

	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// passwordBreachRefusal adds password.ErrPasswordBreached to a journaled
// breached-password generation refusal, first time or replayed, keeping the
// kernel's typed failure in the chain. Any other error passes unchanged.
func passwordBreachRefusal(err error) error {
	var typed kernel.TypedFeatureFailureError
	if errors.As(err, &typed) && typed.Code == kernel.FeatureFailurePasswordBreached {
		return errors.Join(password.ErrPasswordBreached, err)
	}
	return err
}
