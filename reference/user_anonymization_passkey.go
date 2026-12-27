package reference

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
)

// UserAnonymizationPasskeyConsumerMigrationNamespace is the stable native
// ledger namespace of the passkey consumer's checkpoint and its concurrent
// subject indexes. UserAnonymizationPasskeyMigrationNamespace stays the
// passkey authority index's ledger.
const UserAnonymizationPasskeyConsumerMigrationNamespace = "passkey_user_anonymization"

// UserAnonymizationPasskeyConfig selects the independent signed evidence keys
// owned by the passkey consumer. The owner application is always composed
// with the worker; Contribute never records it, ApplyToOwner does. The
// consumer copies the key map; retain historical keys while their original
// acknowledgements need to remain readable.
type UserAnonymizationPasskeyConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// UserAnonymizationPasskeyWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationPasskeyWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasskey returns the explicitly selected Go worker. It
// cannot run until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationPasskey() (*UserAnonymizationPasskeyWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.passkey == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasskeyWorker{service: UserAnonymizationService(f)}, nil
}

// Contribute erases at most limit of the user's passkey mapping state for the
// original scope from trusted dispatch: enrollment and signin contexts, and
// with passkey signup the signup contexts naming the user, are deleted; every
// mapping loses its display label and last-used time, while its opaque user
// handle and credential IDs stay as tombstones. The batch that finishes
// commits the sole signed acknowledgement; a hold erases nothing and stays
// pending.
func (w *UserAnonymizationPasskeyWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (passkeypg.UserAnonymizeResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return passkeypg.UserAnonymizeResult{}, err
	}
	defer done()
	return native.Contribute(call, scope, limit)
}

// AcknowledgementStatus authenticates the original acknowledgement for the
// exact trusted scope, without erasing or signing again.
func (w *UserAnonymizationPasskeyWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return native.Status(call, scope)
}

// ApplyToOwner records the original signed acknowledgement for this exact
// scope with the identity owner. It neither erases more nor finalizes the
// account.
func (w *UserAnonymizationPasskeyWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizePasskey, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizePasskey{}, err
	}
	defer done()
	return application.Apply(call, scope)
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationPasskeyWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizePasskey, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizePasskey{}, err
	}
	defer done()
	return application.Status(call, scope)
}

func (w *UserAnonymizationPasskeyWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizePasskeyApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.passkeyApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.passkeyApplication, nil
}

func (w *UserAnonymizationPasskeyWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *passkeypg.UserAnonymizeContributor, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.passkey == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.passkey, nil
}

// composeUserAnonymizationPasskey selects the passkey consumer only on a graph
// that composes passkeys; its signup erasure follows the graph's passkey
// signup selection, whose history adds the signup contexts.
func composeUserAnonymizationPasskey(c StoreConfiguration, d ReferenceDependencies, maximum time.Duration) (*passkeypg.UserAnonymizeContributor, *kernel.UserAnonymizePasskeyApplication, error) {
	n := c.UserAnonymization
	keys := n.Passkey
	if keys == nil {
		return nil, nil, nil
	}
	if c.Passkey == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_user_anonymization_passkey"}
	}
	contract := n.ConsumerContracts["passkey"]
	native, err := passkeypg.NewUserAnonymizeContributor(d.PostgreSQL, passkeypg.UserAnonymizeConfig{
		MaximumDuration: min(maximum, 5*time.Second), ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys, Signup: c.Passkey.Signup != nil,
	})
	if err != nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_user_anonymization_passkey"}
	}
	application, err := kernel.NewUserAnonymizePasskeyApplication(d.PostgreSQL, kernel.UserAnonymizePasskeyApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return nil, nil, err
	}
	return native, application, nil
}

// passkeyUserAnonymizationMigrationCatalog appends the passkey consumer's
// checkpoint and subject indexes after every passkey protocol history.
func (s StoreSet) passkeyUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.passkey == nil {
		return catalog, nil
	}
	source := passkeypg.UserAnonymizeMigrationSource{CheckpointVersion: 1, EnrollmentSubjectVersion: 2, SigninSubjectVersion: 3}
	if n.passkeySignup {
		source.SignupSubjectVersion = 4
	}
	steps, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := make(map[migrations.Version]ModuleID, len(steps))
	for _, step := range steps {
		owners[step.Version()] = "passkey/postgres"
	}
	// The subject indexes build CONCURRENTLY, so the native runner installs
	// the whole history outside Reference's transactional plan.
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPasskeyConsumerMigrationNamespace, history: steps, owners: owners,
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "identity_passkey", tables: []string{"user_anonymizations"}}},
	}), nil
}

// UserAnonymizationPasskeyConsumerMigrations returns the selected passkey
// consumer history. Its indexes build CONCURRENTLY: apply Reference's
// transactional plan first, then run this source with the native PostgreSQL
// migrations runner in UserAnonymizationPasskeyConsumerMigrationNamespace
// before Initialize.
func (s StoreSet) UserAnonymizationPasskeyConsumerMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_passkey_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	f := s.state.features
	selected := !s.state.closed && f != nil && f.composed && f.userAnonymization != nil && f.userAnonymization.passkey != nil
	s.state.mu.Unlock()
	if !selected {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(catalog, func(h migrationHistory) bool {
		return h.namespace == UserAnonymizationPasskeyConsumerMigrationNamespace
	})
	if i < 0 {
		return nil, identity.UnavailableError{}
	}
	return fixedMigrationSource(slices.Clone(catalog[i].history)), nil
}
