package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ContributeDeletionKeys borrows the explicitly selected native owner only
// after startup/tenant admission. It creates no replacement deletion grant,
// human mutation, transaction, cache authority or identity terminalization.
func (a *APIKeyService) ContributeDeletionKeys(ctx context.Context, r apikey.DeletionKeyCommand) (apikey.DeletionKeyResult, error) {
	call, done, n, err := a.enter(ctx, r.TenantID)
	if err != nil {
		return apikey.DeletionKeyResult{}, err
	}
	defer done()
	if n.deletion == nil {
		return apikey.DeletionKeyResult{}, identity.UnavailableError{}
	}
	return n.deletion.ContributeDeletionKeys(call, r)
}

// ReadDeletionConsumerCompletion implements only the selected same-primary
// consumer checkpoint reader for the existing M37 acknowledgement application.
// The supplied transaction remains caller-owned and is never exposed further.
func (a *APIKeyService) ReadDeletionConsumerCompletion(ctx context.Context, tx pgx.Tx, scope kernel.DeletionCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, n, err := a.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	if n.deletion == nil {
		return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
	}
	return n.deletion.ReadDeletionConsumerCompletion(call, tx, scope)
}
