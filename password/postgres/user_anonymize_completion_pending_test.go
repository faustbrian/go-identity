package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeCompletionSourceWrapsPending(t *testing.T) {
	absent := userAnonymizeCompletionPending(ErrPasswordAnonymizationCheckpointAbsent)
	if !errors.Is(absent, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(absent, ErrPasswordAnonymizationCheckpointAbsent) {
		t.Fatal("an absent password checkpoint must read as retryable pending and keep its own sentinel")
	}
	for _, other := range []error{nil, identity.UnavailableError{}, identity.InvalidInputError{Field: "x"}, identity.ConflictError{}} {
		if got := userAnonymizeCompletionPending(other); got != other || got != nil && errors.Is(got, kernel.ErrUserAnonymizeCompletionPending) {
			t.Fatal("a non-absent outcome must pass unchanged", other)
		}
	}
}

func TestReadUserAnonymizePasswordCompletionRefusesTypedNilTx(t *testing.T) {
	var typed *pgxTxStub
	s := &AnonymizedPasswordCompletion{repository: &Repository{}}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
	var invalid identity.InvalidInputError
	if _, err := s.ReadUserAnonymizePasswordCompletion(context.Background(), typed, scope); !errors.As(err, &invalid) {
		t.Fatal("a typed nil transaction must be invalid input", err)
	}
}

type pgxTxStub struct{ pgx.Tx }
