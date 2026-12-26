package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const oauthAnonymizationConsumerID = "identity/oauth"

// ErrUserAnonymizationOutcomeUnknown means the primary did not acknowledge the
// erasure and acknowledgement commit. Query Status or retry the exact scope.
var ErrUserAnonymizationOutcomeUnknown = errors.New("oauth/postgres: user anonymization outcome unknown")

// ErrUserAnonymizationAcknowledgementAbsent means the exact scope has no
// recorded acknowledgement yet: the consumer is still pending. It proves
// neither erasure nor absent custody; complete the consumer and retry.
var ErrUserAnonymizationAcknowledgementAbsent = errors.New("oauth/postgres: user anonymization acknowledgement absent")

// UserAnonymizationState describes one OAuth anonymization consumer.
type UserAnonymizationState string

const (
	// UserAnonymizationApplied carries the committed applied acknowledgement.
	UserAnonymizationApplied UserAnonymizationState = "applied"
	// UserAnonymizationHeld leaves the generation unacknowledged under a legal
	// hold. LifecycleAcknowledgementV1 admits pending only for reconciliation
	// limitations, none of which is a hold, so nothing is sealed or recorded.
	UserAnonymizationHeld UserAnonymizationState = "retained-under-hold"
	// UserAnonymizationNotApplicable carries a not-applicable acknowledgement
	// from a consumer variant whose host keeps no user-keyed state.
	UserAnonymizationNotApplicable UserAnonymizationState = "not-applicable"
)

// UserAnonymizationResult is not authority to terminalize a user.
type UserAnonymizationResult struct {
	State           UserAnonymizationState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// UserAnonymizationConfig is trusted composition input. Schema is the RP
// schema that holds UserAnonymizeMigrationSource. RetainedKeys are this
// consumer's own evidence keys; keep earlier versions while their
// acknowledgements are readable.
type UserAnonymizationConfig struct {
	Schema                 string
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	MaximumDuration        time.Duration
}

// UserAnonymization is the "identity/oauth" consumer of user anonymization.
// One transaction crypto-erases every retained provider token set of the user
// (keeping each row's linkage), erases the secrets of the user's open link and
// reauthentication transactions, settles the user's staged unlink revocations
// as not sent, and records the signed applied acknowledgement. It calls no
// provider and claims no remote revocation. Pre-authentication sign-in state
// carries no user, and logout state carries no provider credential and
// expires within ten minutes; One Tap custody belongs to the separate
// "identity/oauth/onetap" consumer; the pseudonymous reauthentication
// evidence is retained.
type UserAnonymization struct {
	ledger *anonymizationLedger
}

// NewUserAnonymization selects the consumer without I/O. Install
// UserAnonymizeMigrationSource, including its validation phase, first.
func NewUserAnonymization(pool *database.Pool, config UserAnonymizationConfig) (*UserAnonymization, error) {
	ledger, err := newAnonymizationLedger(pool, config, oauthAnonymizationConsumerID, "user_anonymize_acknowledgements", identity.LifecycleAcknowledgementApplied, identity.LifecycleAcknowledgementApplied)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "oauth_user_anonymization"}
	}
	return &UserAnonymization{ledger: ledger}, nil
}

// Format redacts the evidence keys.
func (*UserAnonymization) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.postgres.UserAnonymization(redacted)"))
}

// Complete records the first and only "identity/oauth" acknowledgement for an
// exact admitted generation, erasing in the same transaction. A repeat returns
// the original acknowledgement, even under a later hold; otherwise a hold
// erases nothing and records nothing.
// An unlink revocation still invoking its provider is retryable unavailability:
// its token is erased when the invocation settles or expires.
func (s *UserAnonymization) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	return s.ledger.complete(ctx, scope, s.erase)
}

// Status returns the authenticated original acknowledgement for the scope.
// identity.ForbiddenError means none is recorded; it does not imply erasure.
// Status answers this consumer's own callers, for whom an absent record is a
// refusal to disclose one; ReadUserAnonymizeOAuthCompletion answers the
// kernel application, for which the same absence means the consumer is still
// pending and the application should retry.
func (s *UserAnonymization) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	return s.ledger.status(ctx, scope)
}

// ReadUserAnonymizeOAuthCompletion is the kernel application's completion
// source. It authenticates the original acknowledgement inside the supplied
// transaction and never closes it, erases or signs. A scope with nothing
// recorded yet returns kernel.ErrUserAnonymizeCompletionPending wrapping
// ErrUserAnonymizationAcknowledgementAbsent; the kernel application passes it
// through unchanged and its callers retry.
func (s *UserAnonymization) ReadUserAnonymizeOAuthCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	return s.ledger.completion(ctx, tx, scope)
}

func (s *UserAnonymization) erase(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, source []byte) error {
	schema := rpQuotedSchema(s.ledger.schema)
	tenant, user := string(scope.TenantID), string(scope.UserID)
	// Locking every open revocation before deciding serializes with the
	// claim, which locks the pending row before it starts invoking: a claim
	// committed first is seen here, and a later one finds it not sent.
	rows, err := tx.Query(ctx, `SELECT state FROM `+schema+`.unlink_revocations
 WHERE tenant_id=$1 AND user_id=$2 AND state IN ('pending','invoking') FOR UPDATE`, tenant, user)
	if err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	invoking := false
	for rows.Next() {
		var state string
		if err := rows.Scan(&state); err != nil {
			rows.Close()
			return oauthAnonymizationFailure(ctx)
		}
		invoking = invoking || state == "invoking"
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	if invoking {
		return identity.UnavailableError{}
	}
	statements := []struct {
		sql  string
		args []any
	}{
		{`UPDATE ` + schema + `.token_sets SET local_disposition='erased',erasure_ciphertext_digest=sha256(token_ciphertext),
 token_ciphertext=NULL,erasure_reason='user-anonymized',erasure_source=$3,erasure_at=clock_timestamp()
 WHERE tenant_id=$1 AND user_id=$2 AND local_disposition='retained'`, []any{tenant, user, source}},
		{`UPDATE ` + schema + `.transactions SET pkce_ciphertext=NULL,state_proof_ciphertext=NULL,secrets_erased_at=clock_timestamp(),version=2
 WHERE tenant_id=$1 AND user_id=$2 AND version=1 AND secrets_erased_at IS NULL`, []any{tenant, user}},
		{`UPDATE ` + schema + `.unlink_revocations SET state='not_sent',token_ciphertext=NULL,settled_at=clock_timestamp()
 WHERE tenant_id=$1 AND user_id=$2 AND state='pending'`, []any{tenant, user}},
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			return oauthAnonymizationFailure(ctx)
		}
	}
	return identity.CallerCause(ctx)
}

// oauthAnonymizationSource validates the scope and returns the cascade's
// 16-byte identity, recorded as each token erasure's source.
func oauthAnonymizationSource(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) ([]byte, bool) {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	if ctx == nil || scope.Generation == 0 || user.Validate(scope.TenantID) != nil {
		return nil, false
	}
	if _, err := identity.ParseCascadeID(string(scope.CascadeID)); err != nil {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	return raw, err == nil && len(raw) == 16
}

func oauthAnonymizationFailure(ctx context.Context) error {
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
