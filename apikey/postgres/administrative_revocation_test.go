package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

func TestAdministrativeRevocationRejectsAbsentNativeOwner(t *testing.T) {
	var service *Service
	if out, err := service.RevokeForUser(t.Context(), apikey.AdministrativeRevocation{}); !errors.Is(err, apikey.ErrInvalid) || out.Binding.CommandID != "" {
		t.Fatal("absent native administrator revoked a key", err)
	}
}
