package passwordpostgres

import (
	"errors"
	"testing"

	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Only the kernel's journaled breach gains the domain refusal; the typed
// failure stays in the chain and every other error passes unchanged.
func TestPasswordBreachRefusalMapsOnlyTheJournaledBreach(t *testing.T) {
	var typed kernel.TypedFeatureFailureError
	if err := passwordBreachRefusal(kernel.TypedFeatureFailureError{Code: kernel.FeatureFailurePasswordBreached}); !errors.Is(err, password.ErrPasswordBreached) || !errors.As(err, &typed) || typed.Code != kernel.FeatureFailurePasswordBreached {
		t.Fatal("a journaled breach lost its domain refusal or its typed failure", err)
	}
	other := kernel.TypedFeatureFailureError{Code: kernel.FeatureFailureConflict}
	if err := passwordBreachRefusal(other); errors.Is(err, password.ErrPasswordBreached) || err != error(other) {
		t.Fatal("another journaled failure became a breach", err)
	}
	plain := errors.New("synthetic")
	if passwordBreachRefusal(plain) != plain || passwordBreachRefusal(nil) != nil {
		t.Fatal("an unrelated error was changed")
	}
}
