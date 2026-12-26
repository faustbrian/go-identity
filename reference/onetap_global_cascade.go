package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

const oneTapGlobalConsumerID = "identity/oauth/onetap"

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
// original acknowledgement. It owns no background work and mounts no endpoint.
func (w WorkerSet) AcknowledgeOneTapGlobalCompromise(ctx context.Context, scope kernel.OneTapGlobalConsumerScope) (kernel.OneTapGlobalConsumerAdmission, error) {
	return w.acknowledgeOneTapGlobal(ctx, scope, kernel.AcknowledgeOneTapGlobalConsumer)
}

// AcknowledgeOneTapGlobalLogout is AcknowledgeOneTapGlobalCompromise for one
// committed global logout cascade. A compromise cascade never admits here.
func (w WorkerSet) AcknowledgeOneTapGlobalLogout(ctx context.Context, scope kernel.OneTapGlobalConsumerScope) (kernel.OneTapGlobalConsumerAdmission, error) {
	return w.acknowledgeOneTapGlobal(ctx, scope, kernel.AcknowledgeOneTapGlobalLogoutConsumer)
}

func (w WorkerSet) acknowledgeOneTapGlobal(ctx context.Context, scope kernel.OneTapGlobalConsumerScope, acknowledge func(context.Context, pgx.Tx, kernel.OneTapGlobalConsumerScope, kernel.StatusConsumerContract) (kernel.OneTapGlobalConsumerAdmission, error)) (kernel.OneTapGlobalConsumerAdmission, error) {
	s := w.state
	if s == nil || s.features == nil || s.features.oneTap == nil || s.features.globalAuthorityAdvance == nil || s.features.oneTapGlobalContract == (kernel.StatusConsumerContract{}) || ctx == nil {
		return kernel.OneTapGlobalConsumerAdmission{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return kernel.OneTapGlobalConsumerAdmission{}, err
	}
	defer done()
	tx, err := s.pool.Raw().Begin(bounded)
	if err != nil {
		return kernel.OneTapGlobalConsumerAdmission{}, oneTapGlobalFailure(bounded)
	}
	defer func() { _ = tx.Rollback(bounded) }() // a no-op after Commit; on an ended context pgx closes the connection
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
