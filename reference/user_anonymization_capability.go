package reference

import (
	"context"
	"slices"
	"time"

	identitycapability "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationCapabilityConfig selects the capability/postgres
// anonymization consumer: its signed evidence keys and batch size. It revokes
// every still-usable one-use grant of the anonymized user and records one
// acknowledgement; the ledger keeps its replay evidence. It is required
// exactly when the graph composes a capability-issuing feature (the
// identity_capability history), and refused otherwise.
type UserAnonymizationCapabilityConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// BatchSize bounds the grants one Contribute call revokes, 1..1024.
	BatchSize uint16
}

// userAnonymizationCapabilityState is the composed capability consumer and
// its owner application.
type userAnonymizationCapabilityState struct {
	batch       int
	contributor *identitycapability.UserAnonymizeContributor
	application *kernel.UserAnonymizeCapabilityApplication
}

// UserAnonymizationCapabilityWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationCapabilityWorker struct{ service UserAnonymizationService }

// UserAnonymizationCapability returns the selected Go worker. It cannot run
// until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationCapability() (*UserAnonymizationCapabilityWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.capability == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationCapabilityWorker{service: UserAnonymizationService(f)}, nil
}

// Contribute runs one bounded revocation batch; the final batch records the
// sole capability/postgres acknowledgement. Once the cascade settles, read it
// with AcknowledgementStatus instead.
func (w *UserAnonymizationCapabilityWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identitycapability.UserAnonymizeResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identitycapability.UserAnonymizeResult{}, err
	}
	defer done()
	return state.contributor.Contribute(call, scope, state.batch)
}

// AcknowledgementStatus authenticates the original acknowledgement without
// revoking anything.
func (w *UserAnonymizationCapabilityWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return state.contributor.Status(call, scope)
}

// ApplyToOwner records the original capability/postgres acknowledgement with
// the identity owner. It neither revokes more nor finalizes the account.
func (w *UserAnonymizationCapabilityWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeCapability, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeCapability{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.application.Apply(call, scope))
}

// ApplicationStatus returns the owner's original application.
func (w *UserAnonymizationCapabilityWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeCapability, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeCapability{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.application.Status(call, scope))
}

func (w *UserAnonymizationCapabilityWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *userAnonymizationCapabilityState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.capability == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.capability, nil
}

// attachUserAnonymizationCapability composes the selected capability/postgres
// consumer and its owner application on the primary.
func attachUserAnonymizationCapability(c StoreConfiguration, d ReferenceDependencies, n *userAnonymizationState) error {
	if n == nil || c.UserAnonymization == nil || c.UserAnonymization.Capability == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_capability"}
	a := c.UserAnonymization.Capability
	if a.BatchSize < 1 || a.BatchSize > 1024 || c.PasswordVerification == nil || d.PostgreSQL == nil || d.PostgreSQL.Raw() == nil {
		return invalid
	}
	u := c.UserAnonymization
	maximum := min(c.PasswordVerification.Native.Coordinator.MaximumDuration, 5*time.Second)
	contributor, err := identitycapability.NewUserAnonymizeContributor(d.PostgreSQL, identitycapability.UserAnonymizeConfig{
		MaximumDuration: maximum, ConsumerContract: u.ConsumerContracts["capability/postgres"], RetentionPolicyVersion: u.RetentionPolicyVersion,
		CurrentKeyVersion: a.CurrentKeyVersion, RetainedKeys: a.RetainedKeys,
	})
	if err != nil {
		return invalid
	}
	application, err := kernel.NewUserAnonymizeCapabilityApplication(d.PostgreSQL, kernel.UserAnonymizeCapabilityApplicationConfig{
		ConsumerContract: u.ConsumerContracts["capability/postgres"], RetentionPolicyVersion: u.RetentionPolicyVersion,
		MaximumDuration: maximum, Completion: contributor,
	})
	if err != nil {
		return invalid
	}
	n.capability = &userAnonymizationCapabilityState{batch: int(a.BatchSize), contributor: contributor, application: application}
	return nil
}

// UserAnonymizationCapabilityMigrationNamespace owns the capability/postgres
// anonymization checkpoint, a transactional history after the one-use ledger
// and the kernel anonymization cascade.
const UserAnonymizationCapabilityMigrationNamespace = "identity_capability_user_anonymization"

// UserAnonymizationCapabilityIndexMigrationNamespace owns the concurrent
// usable-subject index the revocation batches read. Apply it through the
// native migration runner (UserAnonymizationCapabilityIndexMigrationSource).
const UserAnonymizationCapabilityIndexMigrationNamespace = "identity_capability_user_anonymization_subject"

func userAnonymizationCapabilitySteps(ctx context.Context) ([]migrations.Migration, error) {
	return (identitycapability.UserAnonymizeMigrationSource{CheckpointVersion: 1, SubjectIndexVersion: 2}).Load(ctx)
}

type userAnonymizationCapabilityIndexSource struct{}

func (userAnonymizationCapabilityIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := userAnonymizationCapabilitySteps(ctx)
	if err != nil {
		return nil, err
	}
	return steps[1:], nil
}

// UserAnonymizationCapabilityIndexMigrationSource returns the native
// concurrent index for a selected capability consumer. Reference applies the
// transactional checkpoint separately; the index must not join a
// transactional command batch.
func (s StoreSet) UserAnonymizationCapabilityIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.capability == nil {
		return nil, identity.UnavailableError{}
	}
	return userAnonymizationCapabilityIndexSource{}, nil
}

func (s StoreSet) capabilityUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil {
		return catalog, nil
	}
	ledger := slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_capability" })
	// A capability-issuing feature composes capability/postgres, so without
	// its consumer no anonymization could settle; and the consumer revokes in
	// the one-use ledger, so it needs a feature that installs it.
	if ledger && n.capability == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_capability_required"}
	}
	if n.capability == nil {
		return catalog, nil
	}
	if !ledger {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_capability"}
	}
	steps, err := userAnonymizationCapabilitySteps(ctx)
	if err != nil {
		return nil, err
	}
	const owner ModuleID = "capability/postgres/identity"
	return append(catalog,
		migrationHistory{namespace: UserAnonymizationCapabilityMigrationNamespace, history: steps[:1],
			owners: map[migrations.Version]ModuleID{1: owner},
			guards: []migrationGuard{{version: 1, schema: "public", tables: []string{"capability_identity_user_anonymizations"},
				functions: []string{"keep_capability_identity_user_anonymization"}}}},
		migrationHistory{namespace: UserAnonymizationCapabilityIndexMigrationNamespace, history: steps[1:], nativeOnly: true, nativeAfterReference: true,
			owners: map[migrations.Version]ModuleID{2: owner},
			guards: []migrationGuard{{version: 2, schema: "public", tables: []string{"capability_identity_one_use_usable_subject_idx"}}}},
	), nil
}
