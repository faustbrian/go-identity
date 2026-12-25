package passwordpostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// A stored row that fails to decode is an integrity fault, not a refusal: a
// keyed caller must see unavailable (503), never the definite 403 a revoked
// session earns.
func TestStoredSessionRefusalKeepsDecodeFaultsUnavailable(t *testing.T) {
	err := storedSessionRefusal(sessionpg.StoredSession{})
	if !errors.Is(err, password.ErrPasswordWork) || errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an undecodable stored session was reported as a refusal", err)
	}
}
