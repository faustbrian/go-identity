package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReadUserAnonymizeSessionCompletionRejectsInvalidInvocation(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "completion-owner", UserID: "original-user", CascadeID: cascade, Generation: 2}
	store := &AnonymizedSessionCompletion{repository: &Repository{maximumDuration: time.Second}}
	tx := &borrowedSessionCompletionTestTx{}
	for _, kind := range []string{"nil-store", "unconfigured-store", "nil-transaction", "typed-nil-transaction", "nil-context", "missing-tenant", "missing-user", "missing-cascade", "missing-generation"} {
		t.Run(kind, func(t *testing.T) {
			owner, call, savedScope := store, t.Context(), scope
			var borrowed pgx.Tx = tx
			switch kind {
			case "nil-store":
				owner = nil
			case "unconfigured-store":
				owner = &AnonymizedSessionCompletion{}
			case "nil-transaction":
				borrowed = nil
			case "typed-nil-transaction":
				borrowed = (*borrowedSessionCompletionTestTx)(nil)
			case "nil-context":
				call = nil
			case "missing-tenant":
				savedScope.TenantID = ""
			case "missing-user":
				savedScope.UserID = ""
			case "missing-cascade":
				savedScope.CascadeID = ""
			case "missing-generation":
				savedScope.Generation = 0
			}
			ack, err := owner.ReadUserAnonymizeSessionCompletion(call, borrowed, savedScope)
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "session_anonymization_completion_scope" || ack.Valid() {
				t.Fatal("an invalid borrowed invocation must return only the redacted scope error", err)
			}
		})
	}

	t.Run("cancelled", func(t *testing.T) {
		call, cancel := context.WithCancel(t.Context())
		cancel()
		ack, err := store.ReadUserAnonymizeSessionCompletion(call, tx, scope)
		if _, ok := errors.AsType[identity.CancelledError](err); !ok || ack.Valid() {
			t.Fatal("cancellation must remain distinct without querying or closing the borrowed transaction", err)
		}
	})
}

// Every transaction method panics if an invalid invocation reaches storage or
// attempts to take ownership of the caller's transaction.
type borrowedSessionCompletionTestTx struct{ pgx.Tx }
