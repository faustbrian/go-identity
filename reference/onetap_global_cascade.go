package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// oneTapConsumerID is the identity/oauth/onetap consumer of both the global
// authority advance and user anonymization.
const oneTapConsumerID = "identity/oauth/onetap"

// oneTapGlobalConsumerMigrations returns, from version first, the ordered
// acknowledgement-shape chain the One Tap arm depends on: the proxy arm adds
// the acknowledgement columns and the first shape, the risk arm replaces it,
// and the One Tap arm replaces that in turn.
func oneTapGlobalConsumerMigrations(ctx context.Context, first migrations.Version) ([]migrations.Migration, error) {
	var steps []migrations.Migration
	for _, source := range []func(migrations.Version) migrations.Source{
		func(v migrations.Version) migrations.Source {
			return kernel.OAuthProxyGlobalConsumerMigrationSource{Version: v}
		},
		func(v migrations.Version) migrations.Source {
			return kernel.RiskGlobalConsumerMigrationSource{Version: v}
		},
		func(v migrations.Version) migrations.Source {
			return kernel.OneTapGlobalConsumerMigrationSource{Version: v}
		},
	} {
		loaded, err := source(first + migrations.Version(len(steps))).Load(ctx)
		if err != nil {
			return nil, err
		}
		steps = append(steps, loaded...)
	}
	return steps, nil
}

// AcknowledgeOneTapGlobalCompromise records the identity/oauth/onetap consumer
// of one committed global compromise as applied. Every One Tap callback
// re-checks the directory authority versions its start was admitted under, so
// the advance itself has already ended every earlier sign-in and link flow and
// there is nothing to drain. A deployment that composes the global advance
// with One Tap must call it for each committed compromise; a replay returns the
// original acknowledgement. owner is the separate operator-owned pool on this
// graph's primary that holds the global-consumer acknowledgement privilege;
// the runtime pool never writes global-consumer state. It owns no background
// work and mounts no endpoint.
func (w WorkerSet) AcknowledgeOneTapGlobalCompromise(ctx context.Context, owner *database.Pool, scope kernel.OneTapGlobalConsumerScope) (kernel.OneTapGlobalConsumerAdmission, error) {
	return w.acknowledgeOneTapGlobal(ctx, owner, scope, kernel.AcknowledgeOneTapGlobalConsumer)
}

// AcknowledgeOneTapGlobalLogout is AcknowledgeOneTapGlobalCompromise for one
// committed global logout cascade. A compromise cascade never admits here.
func (w WorkerSet) AcknowledgeOneTapGlobalLogout(ctx context.Context, owner *database.Pool, scope kernel.OneTapGlobalConsumerScope) (kernel.OneTapGlobalConsumerAdmission, error) {
	return w.acknowledgeOneTapGlobal(ctx, owner, scope, kernel.AcknowledgeOneTapGlobalLogoutConsumer)
}

func (w WorkerSet) acknowledgeOneTapGlobal(ctx context.Context, owner *database.Pool, scope kernel.OneTapGlobalConsumerScope, acknowledge func(context.Context, pgx.Tx, kernel.OneTapGlobalConsumerScope, kernel.StatusConsumerContract) (kernel.OneTapGlobalConsumerAdmission, error)) (kernel.OneTapGlobalConsumerAdmission, error) {
	s := w.state
	if s == nil || s.features == nil || s.features.oneTap == nil || s.features.globalAuthorityAdvance == nil || s.features.oneTapGlobalContract == (kernel.StatusConsumerContract{}) || ctx == nil {
		return kernel.OneTapGlobalConsumerAdmission{}, identity.UnavailableError{}
	}
	// The operator pool must reach this graph's primary but never be the
	// runtime pool itself.
	if owner == nil || owner.Raw() == nil || s.pool == nil || owner.Raw() == s.pool.Raw() || !sameProxyDatabase(owner, s.pool) {
		return kernel.OneTapGlobalConsumerAdmission{}, identity.ForbiddenError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return kernel.OneTapGlobalConsumerAdmission{}, err
	}
	defer done()
	tx, err := owner.Raw().Begin(bounded)
	if err != nil {
		return kernel.OneTapGlobalConsumerAdmission{}, oneTapGlobalFailure(bounded)
	}
	defer func() {
		// A no-op after Commit. The cleanup is detached and bounded so an
		// ended caller context still returns the connection cleanly.
		//glippy:ignore context/no-background -- detached rollback must outlive the caller and is bounded by the store timeout.
		cleanup, stop := context.WithTimeout(context.Background(), s.features.timeout)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	admission, err := acknowledge(bounded, tx, scope, s.features.oneTapGlobalContract)
	if err != nil {
		return kernel.OneTapGlobalConsumerAdmission{}, err
	}
	if err := tx.Commit(bounded); err != nil {
		return kernel.OneTapGlobalConsumerAdmission{}, oneTapGlobalFailure(bounded)
	}
	return admission, nil
}

func oneTapGlobalFailure(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return identity.UnavailableError{}
}
