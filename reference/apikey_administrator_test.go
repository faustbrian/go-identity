package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestAPIKeyAdministratorRetainedHandleCannotBypassGraphLifetime(t *testing.T) {
	var owner *APIKeyService
	if _, err := owner.GetForUser(t.Context(), apikey.AdministrativeGetRequest{}); !errors.Is(err, identity.UnavailableError{}) {
		t.Fatal("nil graph reached administrator native get", err)
	}
	if _, err := owner.ListForUser(t.Context(), apikey.AdministrativeListRequest{}); !errors.Is(err, identity.UnavailableError{}) {
		t.Fatal("nil graph reached administrator native list", err)
	}
	state := &storeState{closed: true}
	owner = &APIKeyService{state: state}
	if _, err := owner.GetForUser(t.Context(), apikey.AdministrativeGetRequest{}); !errors.Is(err, identity.UnavailableError{}) {
		t.Fatal("closed graph reached administrator native get", err)
	}
	if _, err := owner.ListForUser(t.Context(), apikey.AdministrativeListRequest{}); !errors.Is(err, identity.UnavailableError{}) {
		t.Fatal("closed graph reached administrator native list", err)
	}
}
