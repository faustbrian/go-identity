package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Invalid arguments must return before accessing the borrowed transaction.
type unusedPasswordResetOutputTx struct{ pgx.Tx }

func TestUserAnonymizePasswordResetCompletionOutputRequiresBoundedCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		id   identity.CommandID
		tx   pgx.Tx
	}{
		{"no deadline", context.WithoutCancel(t.Context()), "AAAAAAAAAAAAAAAAAAAAAQ", unusedPasswordResetOutputTx{}},
		{"missing command", ctx, "", unusedPasswordResetOutputTx{}},
		{"missing transaction", ctx, "AAAAAAAAAAAAAAAAAAAAAQ", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StageUserAnonymizePasswordResetCompletionOutputErasure(tc.ctx, tc.tx, UserAnonymizeCascadeScope{}, tc.id, UserAnonymizePasswordResetCompletionOutputSelection{})
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "user_anonymize_password_reset_completion_output" || got != (UserAnonymizePasswordResetCompletionOutputResult{}) {
				t.Fatalf("unbounded or incomplete command was not rejected: %v", err)
			}
		})
	}
}
