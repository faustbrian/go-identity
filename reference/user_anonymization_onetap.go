package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationOneTapConfig selects the independent signed evidence keys
// owned by identity/oauth/onetap. The owner application is always composed
// with the worker; Complete never records it, ApplyToOwner does. The store
// copies the key map; retain historical keys while their original
// acknowledgements need to remain readable.
type UserAnonymizationOneTapConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// UserAnonymizationOneTapWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationOneTapWorker struct{ service UserAnonymizationService }

// UserAnonymizationOneTap returns the Go worker composed whenever One Tap and
// user anonymization are both composed. It cannot run until the graph's
// startup has succeeded.
func (f FeatureSet) UserAnonymizationOneTap() (*UserAnonymizationOneTapWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.oneTap == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationOneTapWorker{service: UserAnonymizationService(f)}, nil
}

// Complete erases the user's One Tap link custody for the original scope from
// trusted dispatch and commits the sole signed acknowledgement with it. A hold
// erases and records nothing unless the acknowledgement already exists.
func (w *UserAnonymizationOneTapWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (oauthpg.UserAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return oauthpg.UserAnonymizationResult{}, err
	}
	defer done()
	return native.Complete(call, scope)
}

// AcknowledgementStatus authenticates the original acknowledgement for the
// exact trusted scope, without erasing or signing again.
func (w *UserAnonymizationOneTapWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (oauthpg.UserAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return oauthpg.UserAnonymizationResult{}, err
	}
	defer done()
	return native.Status(call, scope)
}

// ApplyToOwner records the original signed acknowledgement for this exact
// scope with the identity owner. It neither erases more nor finalizes the
// account.
func (w *UserAnonymizationOneTapWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOneTap, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOneTap{}, err
	}
	defer done()
	return application.Apply(call, scope)
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationOneTapWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOneTap, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOneTap{}, err
	}
	defer done()
	return application.Status(call, scope)
}

func (w *UserAnonymizationOneTapWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeOneTapApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.oneTapApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.oneTapApplication, nil
}

func (w *UserAnonymizationOneTapWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *oauthpg.OneTapUserAnonymization, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.oneTap == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.oneTap, nil
}

func composeUserAnonymizationOneTap(c StoreConfiguration, d ReferenceDependencies, maximum time.Duration) (string, *oauthpg.OneTapUserAnonymization, *kernel.UserAnonymizeOneTapApplication, error) {
	n := c.UserAnonymization
	keys := n.OneTap
	if keys == nil || c.OneTap == nil {
		return "", nil, nil, nil
	}
	schema := c.OneTap.Start.Schema
	contract := n.ConsumerContracts[oneTapConsumerID]
	native, err := oauthpg.NewOneTapUserAnonymization(d.PostgreSQL, oauthpg.UserAnonymizationConfig{
		Schema: schema, ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys, MaximumDuration: min(maximum, time.Minute),
	})
	if err != nil {
		return "", nil, nil, err
	}
	application, err := kernel.NewUserAnonymizeOneTapApplication(d.PostgreSQL, kernel.UserAnonymizeOneTapApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion,
		MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return "", nil, nil, err
	}
	return schema, native, application, nil
}

// oneTapUserAnonymizationMigrationCatalog appends the identity/oauth/onetap
// anonymization history, which needs the One Tap link grant column, after the
// kernel cascade it references.
func (s StoreSet) oneTapUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.oneTap == nil {
		return catalog, nil
	}
	const version = 1
	steps, err := (oauthpg.OneTapUserAnonymizeMigrationSource{Schema: n.oneTapSchema, Version: version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	index, err := (oauthpg.OneTapUserAnonymizeUserIndexMigrationSource{Schema: n.oneTapSchema, Version: version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_onetap_user_anonymization", history: steps,
		owners: map[migrations.Version]ModuleID{version: "identity/oauth/postgres"},
		guards: []migrationGuard{{version: version, schema: n.oneTapSchema, tables: []string{"onetap_user_anonymize_acknowledgements"}}},
	}, migrationHistory{
		namespace: UserAnonymizationOneTapIndexNamespace, history: index, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{version: "identity/oauth/postgres"},
		guards: []migrationGuard{{version: version, schema: n.oneTapSchema, tables: []string{"onetap_callback_grants_origin_user"}}},
	}), nil
}

// UserAnonymizationOneTapIndexNamespace is the native-only history of the
// concurrent per-user index of One Tap link custody. Apply
// UserAnonymizationOneTapIndexMigrationSource with the native runner under it
// after the Reference histories and before Initialize.
const UserAnonymizationOneTapIndexNamespace = "identity_onetap_user_anonymization_index"

// UserAnonymizationOneTapIndexMigrationSource returns the concurrent index
// history when One Tap anonymization is composed. A failed build leaves an
// invalid index that Initialize refuses; drop it before running the source
// again.
func (s StoreSet) UserAnonymizationOneTapIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.oneTap == nil {
		return nil, identity.UnavailableError{}
	}
	return oauthpg.OneTapUserAnonymizeUserIndexMigrationSource{Schema: f.userAnonymization.oneTapSchema, Version: 1}, nil
}

// requireUserAnonymizationOneTapStorage refuses an absent or invalid
// concurrent user index, so a failed build never runs the consumer.
func (s StoreSet) requireUserAnonymizationOneTapStorage(ctx context.Context, schema string) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.onetap_callback_grants_origin_user')
 AND i.indrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.onetap_callback_grants')
 AND i.indisvalid AND i.indisready AND i.indislive)`, schema).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
