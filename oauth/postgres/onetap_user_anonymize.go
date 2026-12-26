package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const oneTapAnonymizationConsumerID = "identity/oauth/onetap"

// OneTapUserAnonymization is the "identity/oauth/onetap" consumer of user
// anonymization. One transaction erases the sealed proof custody of every
// unerased One Tap link flow the user started, which also makes the flow
// uncompletable, removes the user from all of their One Tap grants so drain
// and recovery treat them as unattributed, erases the secrets of any open
// transaction of the user in the One Tap schema, and records the signed
// applied acknowledgement. Anonymous sign-in flows carry no user and are left
// to their five-minute expiry. It calls no provider. Config.Schema is the One
// Tap schema.
type OneTapUserAnonymization struct {
	ledger *anonymizationLedger
}

// NewOneTapUserAnonymization selects the consumer without I/O. Install
// OneTapUserAnonymizeMigrationSource first.
func NewOneTapUserAnonymization(pool *database.Pool, config UserAnonymizationConfig) (*OneTapUserAnonymization, error) {
	ledger, err := newAnonymizationLedger(pool, config, oneTapAnonymizationConsumerID, "onetap_user_anonymize_acknowledgements", identity.LifecycleAcknowledgementApplied, identity.LifecycleAcknowledgementApplied)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "oauth_onetap_user_anonymization"}
	}
	return &OneTapUserAnonymization{ledger: ledger}, nil
}

// Format redacts the evidence keys.
func (*OneTapUserAnonymization) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.postgres.OneTapUserAnonymization(redacted)"))
}

// Complete records the first and only "identity/oauth/onetap"
// acknowledgement for an exact admitted generation, erasing in the same
// transaction. A repeat returns the original acknowledgement, even under a
// later hold; otherwise a hold erases nothing and records nothing.
func (s *OneTapUserAnonymization) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_onetap_user_anonymization_scope"}
	}
	return s.ledger.complete(ctx, scope, s.erase)
}

// Status returns the authenticated original acknowledgement for the scope.
// identity.ForbiddenError means none is recorded; it does not imply erasure.
func (s *OneTapUserAnonymization) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_onetap_user_anonymization_scope"}
	}
	return s.ledger.status(ctx, scope)
}

// ReadUserAnonymizeOneTapCompletion is the kernel application's completion
// source. It authenticates the original acknowledgement inside the supplied
// transaction and never closes it, erases or signs. A scope with nothing
// recorded yet returns kernel.ErrUserAnonymizeCompletionPending.
func (s *OneTapUserAnonymization) ReadUserAnonymizeOneTapCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "oauth_onetap_user_anonymization_scope"}
	}
	return s.ledger.completion(ctx, tx, scope)
}

func (s *OneTapUserAnonymization) erase(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, _ []byte) error {
	schema := rpQuotedSchema(s.ledger.schema)
	tenant, user := string(scope.TenantID), string(scope.UserID)
	for _, statement := range []string{
		`UPDATE ` + schema + `.onetap_callback_grants SET proof_ciphertext=NULL,erased_at=greatest(pg_catalog.clock_timestamp(),issued_at)
 WHERE tenant_id=$1 AND origin_user_id=$2 AND erased_at IS NULL`,
		`UPDATE ` + schema + `.onetap_callback_grants SET origin_user_id=NULL WHERE tenant_id=$1 AND origin_user_id=$2`,
		`UPDATE ` + schema + `.transactions SET pkce_ciphertext=NULL,state_proof_ciphertext=NULL,secrets_erased_at=pg_catalog.clock_timestamp(),version=2
 WHERE tenant_id=$1 AND user_id=$2 AND version=1 AND secrets_erased_at IS NULL`,
	} {
		if _, err := tx.Exec(ctx, statement, tenant, user); err != nil {
			return oauthAnonymizationFailure(ctx)
		}
	}
	return identity.CallerCause(ctx)
}
