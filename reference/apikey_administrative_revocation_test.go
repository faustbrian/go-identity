package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestAPIKeyAdministrativeRevocationCannotBypassGraphLifetime(t *testing.T) {
	var owner *APIKeyService
	if out, err := owner.RevokeForUser(t.Context(), apikey.AdministrativeRevocation{}); !errors.Is(err, identity.UnavailableError{}) || out.Binding.CommandID != "" {
		t.Fatal("nil graph reached administrator revocation", err)
	}
	owner = &APIKeyService{state: &storeState{closed: true}}
	if out, err := owner.RevokeForUser(t.Context(), apikey.AdministrativeRevocation{}); !errors.Is(err, identity.UnavailableError{}) || out.Binding.CommandID != "" {
		t.Fatal("closed graph reached administrator revocation", err)
	}
}
