package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeReauthenticationRecordRejectsMissingNativeOwner(t *testing.T) {
	var repository *Repository
	for _, ctx := range []context.Context{nil, context.Background()} {
		got, err := repository.StageUserAnonymizeReauthenticationRecordErasure(ctx, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, identity.CommandID("invalid"))
		if got != 0 || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("missing owner returned a provisional disposition", err)
		}
	}
}
