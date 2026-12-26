package reference

import (
	"context"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	riskvalkey "github.com/faustbrian/go-identity/risk/valkey"
)

// UserAnonymizationRiskConfig selects the identity/risk anonymization
// consumer: its signed evidence keys and batch size. Its owner application
// is available whenever another consumer composes the shared owner chain. The risk store is always
// composed, so it is required whenever UserAnonymization is selected. The
// consumer waits after admission for the policy's counter window bound (and
// with Valkey velocity the longer Valkey replay horizon) and for the velocity
// journal prune, so no velocity state of the user remains.
type UserAnonymizationRiskConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// BatchSize bounds the evidence rows one Contribute call erases, 1..1024.
	BatchSize uint16
}

// userAnonymizationRiskState is the composed risk consumer and its owner
// application.
type userAnonymizationRiskState struct {
	batch       int
	velocity    bool
	contributor *riskpg.UserAnonymizeContributor
	application *kernel.UserAnonymizeRiskApplication
	schema      string
}

// UserAnonymizationRiskWorker borrows the initialized primary graph. It owns
// no background work and does not settle the account.
type UserAnonymizationRiskWorker struct{ service UserAnonymizationService }

// UserAnonymizationRisk returns the selected Go worker. It cannot run until
// the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationRisk() (*UserAnonymizationRiskWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.risk == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationRiskWorker{service: UserAnonymizationService(f)}, nil
}

// Contribute runs one bounded erasure batch. A pending result that is not held
// carries RetryAfter, the time until live evidence expires or the velocity
// window has passed; call again no sooner. The final batch records the sole
// identity/risk acknowledgement.
func (w *UserAnonymizationRiskWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (riskpg.UserAnonymizeResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return riskpg.UserAnonymizeResult{}, err
	}
	defer done()
	// The journal is keyed by the velocity tenant, which is the identity
	// tenant; a tenant outside the configured velocity tenants has no journal
	// to prune and is refused rather than acknowledged.
	if state.velocity && w.service.state.tenants[string(scope.TenantID)] == nil {
		return riskpg.UserAnonymizeResult{}, identity.UnavailableError{}
	}
	return state.contributor.Contribute(call, scope, state.batch)
}

// AcknowledgementStatus authenticates the original acknowledgement without
// erasing anything.
func (w *UserAnonymizationRiskWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return state.contributor.Status(call, scope)
}

// ApplyToOwner records the original identity/risk acknowledgement with the
// identity owner. It neither erases more nor finalizes the account.
func (w *UserAnonymizationRiskWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeRisk, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeRisk{}, err
	}
	defer done()
	// The risk consumer is always composed, but its owner application
	// needs the shared owner chain, which other consumers select; it never
	// selects that chain by itself.
	if !w.service.state.features.userAnonymization.ownerApplicationsComposed() {
		return kernel.AppliedUserAnonymizeRisk{}, identity.UnavailableError{}
	}
	return state.application.Apply(call, scope)
}

// ApplicationStatus returns the owner's original application.
func (w *UserAnonymizationRiskWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeRisk, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeRisk{}, err
	}
	defer done()
	// The risk consumer is always composed, but its owner application
	// needs the shared owner chain, which other consumers select; it never
	// selects that chain by itself.
	if !w.service.state.features.userAnonymization.ownerApplicationsComposed() {
		return kernel.AppliedUserAnonymizeRisk{}, identity.UnavailableError{}
	}
	return state.application.Status(call, scope)
}

func (w *UserAnonymizationRiskWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *userAnonymizationRiskState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.risk == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.risk, nil
}

// attachUserAnonymizationRisk composes the identity/risk consumer over the
// graph's risk schema, waiting out the policy's maximum velocity window. It is
// required whenever user anonymization is selected.
func attachUserAnonymizationRisk(c StoreConfiguration, d ReferenceDependencies, schema string, policy risk.Policy, journal riskpg.VelocityJournal, durable riskpg.DurableCounterStore, valkeyVelocity bool, n *userAnonymizationState) error {
	if n == nil || c.UserAnonymization == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_risk"}
	a := c.UserAnonymization.Risk
	if a == nil || a.BatchSize < 1 || a.BatchSize > 1024 || c.PasswordVerification == nil {
		return invalid
	}
	// The contributor's prune and retention reads take a second connection
	// while its own transaction holds one.
	if d.PostgreSQL == nil || d.PostgreSQL.Raw() == nil || d.PostgreSQL.Raw().Config().MaxConns < 2 {
		return identity.InvalidInputError{Field: "reference_user_anonymization_risk_pool"}
	}
	u := c.UserAnonymization
	contributor, err := riskpg.NewUserAnonymizeContributor(d.PostgreSQL, riskpg.UserAnonymizeConfig{
		Schema: schema, VelocityWindow: userAnonymizationVelocityWindow(policy, valkeyVelocity), Velocity: journal, Durable: durable,
		MaximumDuration:  min(c.PasswordVerification.Native.Coordinator.MaximumDuration, 5*time.Second),
		ConsumerContract: u.ConsumerContracts["identity/risk"], RetentionPolicyVersion: u.RetentionPolicyVersion,
		CurrentKeyVersion: a.CurrentKeyVersion, RetainedKeys: a.RetainedKeys,
	})
	if err != nil {
		return invalid
	}
	application, err := kernel.NewUserAnonymizeRiskApplication(d.PostgreSQL, kernel.UserAnonymizeRiskApplicationConfig{
		ConsumerContract: u.ConsumerContracts["identity/risk"], RetentionPolicyVersion: u.RetentionPolicyVersion,
		MaximumDuration: min(c.PasswordVerification.Native.Coordinator.MaximumDuration, 5*time.Second), Completion: contributor,
	})
	if err != nil {
		return invalid
	}
	n.risk = &userAnonymizationRiskState{batch: int(a.BatchSize), velocity: valkeyVelocity, contributor: contributor, application: application, schema: schema}
	return nil
}

// userAnonymizationVelocityWindow is how long after admission velocity state
// may still exist: the policy's counter window bound, and with Valkey velocity
// at least the Valkey replay horizon, which outlives any counter window.
func userAnonymizationVelocityWindow(policy risk.Policy, valkeyVelocity bool) time.Duration {
	window := policy.MaximumVelocityWindow()
	if valkeyVelocity {
		window = max(window, riskvalkey.ReplayHorizon)
	}
	return window
}

// UserAnonymizationRiskMigrationNamespace owns the identity/risk anonymization
// checkpoint in the risk schema. It is a transactional history in the
// Reference plan, after the kernel anonymization cascade.
const UserAnonymizationRiskMigrationNamespace = "identity_risk_user_anonymization"

func (s StoreSet) riskUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.risk == nil {
		return catalog, nil
	}
	steps, err := (riskpg.UserAnonymizeMigrationSource{Schema: n.risk.schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationRiskMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/risk/postgres"},
		guards: []migrationGuard{{version: 1, schema: n.risk.schema, tables: []string{"user_anonymizations"}}},
	}), nil
}
