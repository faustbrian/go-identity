package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const proxyPreviewAnonymizationConsumerID = "identity/oauth/proxy"

// ProxyPreviewAnonymization is the "identity/oauth/proxy" consumer of user
// anonymization in the preview deployment, whose identity kernel admits the
// cascade. The proxy keeps no user-keyed secret: a preview binding holds
// encrypted provider evidence only until its callback settles it (at most
// five minutes), and the account association that settlement writes holds
// opaque identifiers and versions, retained unchanged as pseudonymous
// retirement evidence. The applied variant, for a preview that retains
// associations, locks the user's associations, fails closed if any associated
// binding is unsettled (an unreachable integrity fault), and otherwise records
// the signed applied acknowledgement. The not-applicable variant, for a
// preview that retains none, records a not-applicable acknowledgement and
// refuses with identity.ConflictError a user that has an association. Either
// variant returns an acknowledgement already recorded by the other. Production custody is keyed by
// flow, never by a preview user, and is untouched. A new proxied callback for
// the anonymized user fails closed on the kernel's anonymized-user state.
type ProxyPreviewAnonymization struct {
	ledger *anonymizationLedger
	work   anonymizationWork
}

// NewProxyPreviewAnonymization selects the applied consumer for a preview
// that retains account associations, without I/O. Schema is the preview OAuth
// schema holding the preview binding and association histories and
// ProxyPreviewAnonymizationMigrationSource.
func NewProxyPreviewAnonymization(pool *database.Pool, config UserAnonymizationConfig) (*ProxyPreviewAnonymization, error) {
	return newProxyPreviewAnonymization(pool, config, identity.LifecycleAcknowledgementApplied)
}

// NewProxyPreviewAnonymizationNotApplicable selects the not-applicable
// consumer for a preview that retains no account association, and so no
// user-keyed proxy state: preview bindings are keyed by flow. Only the
// acknowledgement table is required. It refuses with identity.ConflictError
// when the schema holds an association for the user.
func NewProxyPreviewAnonymizationNotApplicable(pool *database.Pool, config UserAnonymizationConfig) (*ProxyPreviewAnonymization, error) {
	return newProxyPreviewAnonymization(pool, config, identity.LifecycleAcknowledgementNotApplicable)
}

func newProxyPreviewAnonymization(pool *database.Pool, config UserAnonymizationConfig, status identity.LifecycleAcknowledgementStatus) (*ProxyPreviewAnonymization, error) {
	ledger, err := newAnonymizationLedger(pool, config, proxyPreviewAnonymizationConsumerID, "proxy_user_anonymize_acknowledgements", status,
		identity.LifecycleAcknowledgementApplied, identity.LifecycleAcknowledgementNotApplicable)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_anonymization"}
	}
	s := &ProxyPreviewAnonymization{ledger: ledger}
	s.work = s.settled
	if status == identity.LifecycleAcknowledgementNotApplicable {
		s.work = s.unassociated
	}
	return s, nil
}

// Format redacts the evidence keys.
func (*ProxyPreviewAnonymization) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.postgres.ProxyPreviewAnonymization(redacted)"))
}

// Complete records the first and only "identity/oauth/proxy" acknowledgement
// for an exact admitted generation. A repeat returns the original, even under
// a later hold; otherwise a hold records nothing. An associated binding that
// is still unsettled is an integrity fault answered as unavailable.
func (s *ProxyPreviewAnonymization) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_proxy_preview_anonymization_scope"}
	}
	return s.ledger.complete(ctx, scope, s.work)
}

// Status returns the authenticated original acknowledgement for the scope.
// identity.ForbiddenError means none is recorded.
func (s *ProxyPreviewAnonymization) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_proxy_preview_anonymization_scope"}
	}
	return s.ledger.status(ctx, scope)
}

// ReadUserAnonymizeOAuthProxyCompletion is the kernel application's
// completion source. A scope with nothing recorded yet returns
// kernel.ErrUserAnonymizeCompletionPending wrapping
// ErrUserAnonymizationAcknowledgementAbsent.
func (s *ProxyPreviewAnonymization) ReadUserAnonymizeOAuthProxyCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "oauth_proxy_preview_anonymization_scope"}
	}
	return s.ledger.completion(ctx, tx, scope)
}

// settled asserts that no binding associated with the user still holds its
// encrypted evidence. The only association writer inserts from a settled
// (version 2) binding in the Work that settles it, and a binding never returns
// to version 1, so this state is unreachable; if storage ever shows it, the
// consumer fails closed as unavailable rather than acknowledging. No new
// association can appear meanwhile: the kernel admission lock holds the
// admitted user, and once admitted the user's anonymized state refuses every
// new callback. The row lock only keeps the observed associations stable
// within this transaction.
func (s *ProxyPreviewAnonymization) settled(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, _ []byte) error {
	schema := rpQuotedSchema(s.ledger.schema)
	rows, err := tx.Query(ctx, `SELECT a.flow_id FROM `+schema+`.proxy_preview_account_associations a
 WHERE a.tenant_id=$1 AND a.user_id=$2 ORDER BY a.flow_id FOR UPDATE`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	// Read every row: FOR UPDATE takes each lock as its row is returned.
	for rows.Next() {
		var flow string
		if err := rows.Scan(&flow); err != nil {
			rows.Close()
			return oauthAnonymizationFailure(ctx)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	var open bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+schema+`.proxy_preview_account_associations a
 JOIN `+schema+`.proxy_preview_bindings b USING(tenant_id,flow_id)
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND b.version=1)`, string(scope.TenantID), string(scope.UserID)).Scan(&open); err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	if open {
		// Integrity fault: an association over an unsettled binding.
		return identity.UnavailableError{}
	}
	return identity.CallerCause(ctx)
}

// unassociated proves the not-applicable selection: a schema that holds an
// association for this user is refused rather than acknowledged as having no
// user-keyed state.
func (s *ProxyPreviewAnonymization) unassociated(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, _ []byte) error {
	var retained bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, rpQuotedSchema(s.ledger.schema)+".proxy_preview_account_associations").Scan(&retained); err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	if !retained {
		return identity.CallerCause(ctx)
	}
	var associated bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+rpQuotedSchema(s.ledger.schema)+`.proxy_preview_account_associations
 WHERE tenant_id=$1 AND user_id=$2)`, string(scope.TenantID), string(scope.UserID)).Scan(&associated); err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	if associated {
		return identity.ConflictError{}
	}
	return identity.CallerCause(ctx)
}
