package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// In keyed preparation a synchronizer that fails the original session's CSRF
// check is the definite ProofDeniedError; unkeyed callers keep ForbiddenError.
func TestActivePrimaryKeyedCSRFMismatchIsDefinite(t *testing.T) {
	primary, _ := trustedDeviceSelfRevokePrimaryFixture(t)
	if _, err := primary.checkedKeys(true); err != nil {
		t.Fatal("original synchronizer refused", err)
	}
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	primary.request.CSRFToken = wrong
	if _, err := primary.checkedKeys(true); err != (identity.ProofDeniedError{}) {
		t.Fatal("keyed synchronizer mismatch was not definite", err)
	}
	if _, err := primary.keys(); err != (identity.ForbiddenError{}) {
		t.Fatal("unkeyed synchronizer mismatch changed class", err)
	}
}
