package reference

import (
	"context"
	"time"

	authorityv5 "github.com/faustbrian/go-authorization/v5/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationAuthorizationConfig holds the signed evidence keys of the
// authorization and authorization/valkey anonymization consumers. It is
// required with UserAnonymization, because authorization is always composed.
type UserAnonymizationAuthorizationConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// UserAnonymizationAuthorizationWorker borrows the initialized primary graph.
// It owns no background work and does not settle the account.
type UserAnonymizationAuthorizationWorker struct{ service UserAnonymizationService }

// UserAnonymizationAuthorization returns the authorization consumer's worker.
// It cannot run until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationAuthorization() (*UserAnonymizationAuthorizationWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.authorization == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationAuthorizationWorker{service: UserAnonymizationService(f)}, nil
}

// Erase deletes the user's role assignment, the role-set evidence whose
// subject is the user and the user's authority epoch in every namespace of
// the tenant, and records the authorization acknowledgement.
func (w *UserAnonymizationAuthorizationWorker) Erase(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.UserAnonymizeAuthorizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.UserAnonymizeAuthorizationResult{}, err
	}
	defer done()
	return native.Erase(call, scope)
}

// CompleteCache records the cited authorization/valkey NotApplicable
// acknowledgement.
func (w *UserAnonymizationAuthorizationWorker) CompleteCache(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.UserAnonymizeAuthorizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.UserAnonymizeAuthorizationResult{}, err
	}
	defer done()
	return native.CompleteCache(call, scope)
}

// ApplyToOwner records the original authorization acknowledgement with the
// identity owner. It neither erases more nor finalizes the account.
func (w *UserAnonymizationAuthorizationWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAuthorization, error) {
	return w.application(ctx, scope, false, (*kernel.UserAnonymizeAuthorizationApplication).Apply)
}

// ApplyCacheToOwner records the original authorization/valkey acknowledgement.
func (w *UserAnonymizationAuthorizationWorker) ApplyCacheToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAuthorization, error) {
	return w.application(ctx, scope, true, (*kernel.UserAnonymizeAuthorizationApplication).Apply)
}

// ApplicationStatus reads the identity owner's authorization application.
func (w *UserAnonymizationAuthorizationWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAuthorization, error) {
	return w.application(ctx, scope, false, (*kernel.UserAnonymizeAuthorizationApplication).Status)
}

// CacheApplicationStatus reads the authorization/valkey application.
func (w *UserAnonymizationAuthorizationWorker) CacheApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAuthorization, error) {
	return w.application(ctx, scope, true, (*kernel.UserAnonymizeAuthorizationApplication).Status)
}

func (w *UserAnonymizationAuthorizationWorker) application(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, cache bool, run func(*kernel.UserAnonymizeAuthorizationApplication, context.Context, kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAuthorization, error)) (kernel.AppliedUserAnonymizeAuthorization, error) {
	if w == nil {
		return kernel.AppliedUserAnonymizeAuthorization{}, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeAuthorization{}, err
	}
	defer done()
	application := state.authorizationApplication
	if cache {
		application = state.authorizationCacheApplication
	}
	if application == nil {
		return kernel.AppliedUserAnonymizeAuthorization{}, identity.UnavailableError{}
	}
	return run(application, call, scope)
}

func (w *UserAnonymizationAuthorizationWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeAuthorization, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.authorization == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.authorization, nil
}

// composeUserAnonymizationAuthorization composes the mandatory authorization
// owner and both owner applications. Authorization is always composed, so a
// user anonymization graph without its keys is refused: every cascade would
// otherwise stay pending on the authorization consumers.
func composeUserAnonymizationAuthorization(d ReferenceDependencies, n *UserAnonymizationConfiguration, maximum time.Duration) (*kernel.UserAnonymizeAuthorization, *kernel.UserAnonymizeAuthorizationApplication, *kernel.UserAnonymizeAuthorizationApplication, error) {
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_authorization"}
	keys := n.Authorization
	if keys == nil {
		return nil, nil, nil, invalid
	}
	native, err := kernel.NewUserAnonymizeAuthorization(d.PostgreSQL, kernel.UserAnonymizeAuthorizationConfig{
		ConsumerContract: n.ConsumerContracts["authorization"], CacheConsumerContract: n.ConsumerContracts["authorization/valkey"],
		RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: min(maximum, time.Minute),
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys,
	})
	if err != nil {
		return nil, nil, nil, invalid
	}
	application, err := kernel.NewUserAnonymizeAuthorizationApplication(d.PostgreSQL, kernel.UserAnonymizeAuthorizationApplicationConfig{
		ConsumerContract: n.ConsumerContracts["authorization"], RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return nil, nil, nil, invalid
	}
	cache, err := kernel.NewUserAnonymizeAuthorizationCacheApplication(d.PostgreSQL, kernel.UserAnonymizeAuthorizationCacheApplicationConfig{
		ConsumerContract: n.ConsumerContracts["authorization/valkey"], RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return nil, nil, nil, invalid
	}
	return native, application, cache, nil
}

// UserAnonymizationAuthorizationMigrationNamespace owns the authorization
// anonymization acknowledgements, the concurrent role-set evidence index and
// the concurrent authority subject index. Apply
// UserAnonymizationAuthorizationMigrationSource with the native runner after
// Reference's plan; startup refuses user anonymization without them.
const UserAnonymizationAuthorizationMigrationNamespace = "identity_authorization_user_anonymization"

// userAnonymizationAuthorizationSource is the kernel acknowledgements, the
// go-authorization subject index the erasure needs to reach a subject
// without scanning its tenant, and, where administrative authorization
// installs role assignments, the role-set evidence index. Versions are fixed
// (1, 3, 4) so a graph that later adds administrative authorization appends
// its index after the installed ones; go-authorization numbers its subject
// index after its own table (version 2).
type userAnonymizationAuthorizationSource struct{ roles bool }

func (s userAnonymizationAuthorizationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_authorization_migration"}
	steps, err := (kernel.UserAnonymizeAuthorizationMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	index, err := authorityv5.AuthoritySubjectIndexMigration(3)
	if err != nil {
		return nil, invalid
	}
	step, err := migrations.NewMigration(migrations.Version(index.Version), index.Name, migrations.TransactionModeNone, index.Up, index.Down)
	if err != nil {
		return nil, invalid
	}
	steps = append(steps, step)
	if s.roles {
		roles, err := (kernel.UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource{Version: 4}).Load(ctx)
		if err != nil {
			return nil, err
		}
		steps = append(steps, roles...)
	}
	return steps, nil
}

// UserAnonymizationAuthorizationMigrationSource returns the native-only
// authorization anonymization history of a graph that composes user
// anonymization.
func (s StoreSet) UserAnonymizationAuthorizationMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.authorization == nil {
		return nil, identity.UnavailableError{}
	}
	return userAnonymizationAuthorizationSource{roles: f.adminAuthorization != nil}, nil
}

// authorizationUserAnonymizationMigrationCatalog appends the native-only
// authorization anonymization history after the kernel cascade, the authority
// table and any role assignment history it references.
func (s StoreSet) authorizationUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	n := f.userAnonymization
	if n == nil || n.authorization == nil {
		return catalog, nil
	}
	roles := f.adminAuthorization != nil
	steps, err := (userAnonymizationAuthorizationSource{roles: roles}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history := migrationHistory{
		namespace: UserAnonymizationAuthorizationMigrationNamespace, history: steps,
		owners:     map[migrations.Version]ModuleID{1: "identity/postgres", 3: "authorization/postgres"},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "identity", tables: []string{"user_anonymize_authorization_acknowledgements"}},
			{version: 3, schema: "public", tables: []string{"authorization_subject_authorities_subject"}}},
	}
	if roles {
		history.owners[4] = "identity/postgres"
		history.guards = append(history.guards, migrationGuard{version: 4, schema: "identity", tables: []string{"identity_user_role_assignment_updates_subject"}})
	}
	return append(catalog, history), nil
}
