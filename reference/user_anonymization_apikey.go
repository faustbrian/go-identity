package reference

import (
	"context"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"

	identity "github.com/faustbrian/go-identity"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationAPIKeyConfig selects the identity/apikey and
// identity/apikey/valkey anonymization consumer: its signed evidence keys and
// its page sizes. It is required whenever HTTPAPIKeyDeleteExpired is composed;
// a self-service APIKey graph refuses password MFA and so cannot select user
// anonymization. Retain
// historical keys while their acknowledgements need to remain readable.
type UserAnonymizationAPIKeyConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	BatchSize         uint16
	EvidenceBatchSize uint16
}

// UserAnonymizationAPIKeyWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationAPIKeyWorker struct{ service UserAnonymizationService }

// UserAnonymizationAPIKey returns the selected Go worker. It cannot run until
// the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationAPIKey() (*UserAnonymizationAPIKeyWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.apiKey == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationAPIKeyWorker{service: UserAnonymizationService(f)}, nil
}

// Scrub runs one page: it revokes and blanks a bounded page of the user's own
// keys, then removes a bounded batch of their command evidence. Pass each
// Next back until Done, then call Complete.
func (w *UserAnonymizationAPIKeyWorker) Scrub(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after apikeypg.UserAnonymizationCursor) (apikeypg.UserAnonymizationPage, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return apikeypg.UserAnonymizationPage{}, err
	}
	defer done()
	return native.Scrub(call, scope, after)
}

// Complete records the identity/apikey acknowledgement once nothing remains.
func (w *UserAnonymizationAPIKeyWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (apikeypg.UserAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return apikeypg.UserAnonymizationResult{}, err
	}
	defer done()
	return native.Complete(call, scope)
}

// CompleteCache records the identity/apikey/valkey NotApplicable
// acknowledgement.
func (w *UserAnonymizationAPIKeyWorker) CompleteCache(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (apikeypg.UserAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return apikeypg.UserAnonymizationResult{}, err
	}
	defer done()
	return native.CompleteCache(call, scope)
}

// ApplyToOwner records the original identity/apikey acknowledgement with the
// identity owner. It neither erases more nor finalizes the account.
func (w *UserAnonymizationAPIKeyWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAPIKey, error) {
	return w.apply(ctx, scope, func(n *userAnonymizationState) *kernel.UserAnonymizeAPIKeyApplication { return n.apiKeyApplication })
}

// ApplyCacheToOwner records the original identity/apikey/valkey
// acknowledgement with the identity owner.
func (w *UserAnonymizationAPIKeyWorker) ApplyCacheToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAPIKey, error) {
	return w.apply(ctx, scope, func(n *userAnonymizationState) *kernel.UserAnonymizeAPIKeyApplication {
		return n.apiKeyCacheApplication
	})
}

func (w *UserAnonymizationAPIKeyWorker) apply(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, pick func(*userAnonymizationState) *kernel.UserAnonymizeAPIKeyApplication) (kernel.AppliedUserAnonymizeAPIKey, error) {
	if w == nil {
		return kernel.AppliedUserAnonymizeAPIKey{}, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeAPIKey{}, err
	}
	defer done()
	application := pick(state)
	if application == nil {
		return kernel.AppliedUserAnonymizeAPIKey{}, identity.UnavailableError{}
	}
	return userAnonymizationOwnerApplication(application.Apply(call, scope))
}

func (w *UserAnonymizationAPIKeyWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *apikeypg.UserAnonymization, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.apiKey == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.apiKey, nil
}

// attachUserAnonymizationAPIKey composes the API-key consumer over the user-key
// primary of the selected key storage, either the self-service graph or the
// browser expiry-cleanup graph, after both features exist.
func attachUserAnonymizationAPIKey(c StoreConfiguration, d ReferenceDependencies, n *userAnonymizationState, keys *apiKeyState, maximum time.Duration) error {
	if n == nil || c.UserAnonymization == nil || c.UserAnonymization.APIKey == nil {
		return nil
	}
	if keys == nil || keys.selfOnly == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_apikey"}
	}
	u, a := c.UserAnonymization, c.UserAnonymization.APIKey
	native, err := apikeypg.NewUserAnonymization(keys.selfOnly, apikeypg.UserAnonymizationConfig{
		ConsumerContract: u.ConsumerContracts["identity/apikey"], CacheConsumerContract: u.ConsumerContracts["identity/apikey/valkey"],
		RetentionPolicyVersion: u.RetentionPolicyVersion, BatchSize: a.BatchSize, EvidenceBatchSize: a.EvidenceBatchSize,
		CurrentKeyVersion: a.CurrentKeyVersion, RetainedKeys: a.RetainedKeys,
	})
	if err != nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_apikey"}
	}
	application, err := kernel.NewUserAnonymizeAPIKeyApplication(d.PostgreSQL, kernel.UserAnonymizeAPIKeyApplicationConfig{
		ConsumerContract: u.ConsumerContracts["identity/apikey"], RetentionPolicyVersion: u.RetentionPolicyVersion, MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_apikey"}
	}
	cache, err := kernel.NewUserAnonymizeAPIKeyCacheApplication(d.PostgreSQL, kernel.UserAnonymizeAPIKeyCacheApplicationConfig{
		ConsumerContract: u.ConsumerContracts["identity/apikey/valkey"], RetentionPolicyVersion: u.RetentionPolicyVersion, MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_apikey"}
	}
	n.apiKey, n.apiKeyApplication, n.apiKeyCacheApplication = native, application, cache
	return nil
}

// apiKeyUserAnonymizationMigrationCatalog appends the API-key anonymization
// acknowledgements and per-key evidence index after the kernel cascade and the
// API-key history they reference. The index builds concurrently, so the
// history is installed by its native runner.
func (s StoreSet) apiKeyUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.apiKey == nil {
		return catalog, nil
	}
	steps, err := userAnonymizationAPIKeySource.Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationAPIKeyMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/apikey/postgres", 2: "identity/apikey/postgres"}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "identity_api_keys", tables: []string{"user_anonymize_acknowledgements"}}, {version: 2, schema: "identity_api_keys", tables: []string{"identity_api_keys_command_effects_key"}}},
	}), nil
}

// UserAnonymizationAPIKeyMigrationNamespace owns the API-key anonymization
// acknowledgements and the concurrent per-key evidence index. Apply
// UserAnonymizationAPIKeyMigrationSource with the native runner after
// Reference's plan; startup refuses the worker without them.
const UserAnonymizationAPIKeyMigrationNamespace = "identity_api_key_user_anonymization"

var userAnonymizationAPIKeySource = apikeypg.UserAnonymizationMigrationSource{Version: 1, IndexVersion: 2}

// UserAnonymizationAPIKeyMigrationSource returns the native-only API-key
// anonymization history when the consumer is selected.
func (s StoreSet) UserAnonymizationAPIKeyMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.apiKey == nil {
		return nil, identity.UnavailableError{}
	}
	return userAnonymizationAPIKeySource, nil
}
