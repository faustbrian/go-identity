package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestReadUserAnonymizeSessionCacheCompletionRejectsUnconstructedInvocation(t *testing.T) {
	for _, owner := range []*AnonymizedSessionCacheCompletion{nil, {}, {invalidator: &AnonymizedSessionCacheInvalidator{}}} {
		for _, tx := range []pgx.Tx{nil, (*borrowedSessionCacheCompletionTestTx)(nil), &borrowedSessionCacheCompletionTestTx{}} {
			ack, err := owner.ReadUserAnonymizeSessionCacheCompletion(context.Background(), tx, cacheTargetTestScope())
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "session_anonymization_cache_completion_scope" || ack.Valid() {
				t.Fatal("an unconstructed borrowed reader must return only the redacted scope error", err)
			}
		}
	}
}

// Every method panics if an invalid invocation reaches storage or attempts
// to take ownership of the caller's transaction.
type borrowedSessionCacheCompletionTestTx struct{ pgx.Tx }
