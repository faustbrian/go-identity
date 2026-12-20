package postgres_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

func TestLegacyAdministrativeRevokerRequiresExplicitPrimary(t *testing.T) {
	if owner, err := apikeypg.NewLegacyAdministrativeRevoker(nil); !errors.Is(err, apikey.ErrInvalid) || owner != nil {
		t.Fatal("nil primary admitted imported credential management")
	}
	var owner *apikeypg.LegacyAdministrativeRevoker
	if out, err := owner.RevokeForUser(t.Context(), apikey.AdministrativeRevocation{}); !errors.Is(err, apikey.ErrInvalid) || out.Binding.CommandID != "" {
		t.Fatal("zero legacy owner exposed mutation authority")
	}
}
