package reference

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// UserAnonymizationWebAuthnConfig selects the independent signed evidence
// keys owned by the webauthn consumer. The owner application is always
// composed with the worker; Contribute never records it, ApplyToOwner does.
// The store copies the key map; retain historical keys while their original
// acknowledgements need to remain readable.
type UserAnonymizationWebAuthnConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// UserAnonymizationWebAuthnWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationWebAuthnWorker struct{ service UserAnonymizationService }

// UserAnonymizationWebAuthn returns the explicitly selected Go worker. It
// cannot run until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationWebAuthn() (*UserAnonymizationWebAuthnWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.webauthn == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationWebAuthnWorker{service: UserAnonymizationService(f)}, nil
}

// Contribute erases at most limit of the user's WebAuthn rows for the
// original scope from trusted dispatch: credentials become keyless
// tombstones that keep their RP, credential ID, tenant, user and opaque user
// handle, ceremonies are deleted and effect snapshots are emptied. The batch
// that finishes commits the sole signed acknowledgement; a hold erases
// nothing and stays pending.
func (w *UserAnonymizationWebAuthnWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (webauthnpg.UserAnonymizeResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return webauthnpg.UserAnonymizeResult{}, err
	}
	defer done()
	return native.Contribute(call, scope, limit)
}

// AcknowledgementStatus authenticates the original acknowledgement for the
// exact trusted scope, without erasing or signing again.
func (w *UserAnonymizationWebAuthnWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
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
func (w *UserAnonymizationWebAuthnWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeWebAuthn, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeWebAuthn{}, err
	}
	defer done()
	return application.Apply(call, scope)
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationWebAuthnWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeWebAuthn, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeWebAuthn{}, err
	}
	defer done()
	return application.Status(call, scope)
}

func (w *UserAnonymizationWebAuthnWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeWebAuthnApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.webauthnApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.webauthnApplication, nil
}

func (w *UserAnonymizationWebAuthnWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *webauthnpg.UserAnonymizeContributor, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.webauthn == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.webauthn, nil
}

func composeUserAnonymizationWebAuthn(c StoreConfiguration, d ReferenceDependencies, maximum time.Duration) (*webauthnpg.UserAnonymizeContributor, *kernel.UserAnonymizeWebAuthnApplication, error) {
	n := c.UserAnonymization
	keys := n.WebAuthn
	if keys == nil {
		return nil, nil, nil
	}
	contract := n.ConsumerContracts["webauthn"]
	native, err := webauthnpg.NewUserAnonymizeContributor(d.PostgreSQL, webauthnpg.UserAnonymizeConfig{
		MaximumDuration: min(maximum, 5*time.Second), ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys,
	})
	if err != nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_user_anonymization_webauthn"}
	}
	application, err := kernel.NewUserAnonymizeWebAuthnApplication(d.PostgreSQL, kernel.UserAnonymizeWebAuthnApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return nil, nil, err
	}
	return native, application, nil
}

// webauthnUserAnonymizationMigrationCatalog appends the webauthn consumer's
// checkpoint and erasure-batch indexes. The catalog appends it after every
// WebAuthn protocol history, passkey or security key.
func (s StoreSet) webauthnUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.webauthn == nil {
		return catalog, nil
	}
	steps, err := (webauthnpg.UserAnonymizeMigrationSource{CheckpointVersion: 1, CeremonySubjectVersion: 2, CeremonySignupVersion: 3, EffectSubjectVersion: 4, EffectDiscoveredVersion: 5, EffectSignupVersion: 6}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := make(map[migrations.Version]ModuleID, len(steps))
	for _, step := range steps {
		owners[step.Version()] = "webauthn/postgres"
	}
	// The erasure-batch indexes build CONCURRENTLY, so the native runner
	// installs the whole history outside Reference's transactional plan.
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationWebAuthnMigrationNamespace, history: steps, owners: owners,
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "webauthn", tables: []string{"user_anonymizations"}}},
	}), nil
}

// UserAnonymizationWebAuthnMigrationNamespace is the stable native ledger
// namespace of the webauthn consumer's checkpoint and erasure-batch indexes.
const UserAnonymizationWebAuthnMigrationNamespace = "webauthn_user_anonymization"

// UserAnonymizationWebAuthnMigrations returns the selected webauthn consumer
// history. Its indexes build CONCURRENTLY: apply Reference's transactional
// plan first, then run this source with the native PostgreSQL migrations
// runner in UserAnonymizationWebAuthnMigrationNamespace before Initialize.
func (s StoreSet) UserAnonymizationWebAuthnMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_webauthn_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	f := s.state.features
	selected := !s.state.closed && f != nil && f.composed && f.userAnonymization != nil && f.userAnonymization.webauthn != nil
	s.state.mu.Unlock()
	if !selected {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == UserAnonymizationWebAuthnMigrationNamespace })
	if i < 0 {
		return nil, identity.UnavailableError{}
	}
	return fixedMigrationSource(slices.Clone(catalog[i].history)), nil
}
