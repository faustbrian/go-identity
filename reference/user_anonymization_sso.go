package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// UserAnonymizationSSOConfig selects the signed evidence keys of the sso
// anonymization consumer. It is required exactly when an enterprise SSO
// feature is composed. With enterprise sign-in, which stores provider token
// sets, the worker crypto-erases the user's sets; otherwise it records
// not_applicable. The owner application is always composed with the worker;
// Complete never records it, ApplyToOwner does. The store copies the key
// map; retain historical keys while their acknowledgements must stay readable.
type UserAnonymizationSSOConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

const userAnonymizationSSONamespace = "identity_sso_user_anonymization"

// userAnonymizationSSOTokenErasureNamespace holds the enterprise token
// erasure history that the erasing sso consumer needs. It installs the local
// token disposition without the provider-deletion cascade key, because this
// graph composes no provider token erasure for deletion.
const userAnonymizationSSOTokenErasureNamespace = "identity_sso_token_erasure"

// enterpriseSSOSignInComposed reports whether enterprise sign-in installs
// provider token sets.
func (c StoreConfiguration) enterpriseSSOSignInComposed() bool {
	return c.EnterpriseOIDC != nil || c.EnterpriseOAuth2 != nil || c.EnterpriseSAML != nil
}

// enterpriseSSOComposed reports whether any enterprise SSO feature is
// composed, which makes the sso anonymization consumer this graph's to close.
func (c StoreConfiguration) enterpriseSSOComposed() bool {
	return c.enterpriseSSOSignInComposed() || c.DirectorySync != nil || c.DirectoryProviderSourceAdoption != nil ||
		c.SSOProviderUpdate != nil || c.SSODomainVerification != nil || c.SSOProviderCredentials != nil ||
		c.SSOProviderDeletion != nil || c.SSOProviderDeletionAudit != nil || c.SSOProviderDeletionOIDCCredential != nil ||
		c.SSOProviderDeletionFinalization != nil || c.SSOProviderDeletionOrganization != nil || c.SSOProviderDeletionSCIM != nil ||
		c.SSOProviderDeletionSCIMOrganization != nil || c.SSOProviderDeletionAuthorization != nil ||
		c.SSOProviderDeletionAuthorizationCache != nil || c.SSOProviderDeletionSessionCache != nil ||
		c.SSOProviderEnable != nil || c.SSOProviderRegisterOIDC != nil || c.SSOProviderRegisterOAuth != nil ||
		c.SSOProviderRegisterSAML != nil || c.SSOProviderDisable != nil || c.SSOEnforcementUpdate != nil ||
		c.SSOBreakGlassIssue != nil || c.SSOBreakGlassConsume != nil || c.SSOProviderInventory != nil
}

func composeUserAnonymizationSSO(c StoreConfiguration, d ReferenceDependencies, maximum time.Duration) (*ssopg.SSOAnonymization, *kernel.UserAnonymizeSSOApplication, error) {
	n := c.UserAnonymization
	keys := n.SSO
	if keys == nil {
		return nil, nil, nil
	}
	config := ssopg.SSOAnonymizationConfig{
		Schema: "identity", ConsumerContract: n.ConsumerContracts["sso"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys, MaximumDuration: min(maximum, time.Minute),
	}
	construct := ssopg.NewSSOAnonymizationNotApplicable
	if c.enterpriseSSOSignInComposed() {
		construct = ssopg.NewSSOAnonymization
	}
	native, err := construct(d.PostgreSQL, config)
	if err != nil {
		return nil, nil, err
	}
	application, err := kernel.NewUserAnonymizeSSOApplication(d.PostgreSQL, kernel.UserAnonymizeSSOApplicationConfig{
		ConsumerContract: n.ConsumerContracts["sso"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return nil, nil, err
	}
	return native, application, nil
}

func (s StoreSet) ssoUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.sso == nil {
		return catalog, nil
	}
	if n.ssoErasesTokens {
		erasure, err := ssoTokenErasureMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, erasure)
	}
	const version = 1
	steps, err := (ssopg.UserAnonymizeSSOAcknowledgementMigrationSource{Schema: "identity", Version: version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := map[migrations.Version]ModuleID{}
	for _, step := range steps {
		owners[step.Version()] = "sso/postgres"
	}
	return append(catalog, migrationHistory{
		namespace: userAnonymizationSSONamespace, history: steps, owners: owners,
		guards: []migrationGuard{{version: version, schema: "identity", tables: []string{"sso_user_anonymize_acknowledgements"}}},
	}), nil
}

// ssoTokenErasureMigrationHistory installs the standalone local disposition
// and the token erasure on the enterprise vault, in that order. The guards name
// only the objects each expansion introduces.
func ssoTokenErasureMigrationHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: userAnonymizationSSOTokenErasureNamespace, owners: map[migrations.Version]ModuleID{}}
	for _, step := range []struct {
		source migrations.Source
		guard  migrationGuard
	}{
		{ssopg.ProviderOIDCLocalDispositionStandaloneMigrationSource{Version: 1, ValidationVersion: 2}, migrationGuard{version: 1,
			columns:   []string{"provider_login_token_sets.local_disposition"},
			functions: []string{"keep_oidc_local_token_disposition"}}},
		{ssopg.ProviderTokenErasureMigrationSource{Version: 3, ValidationVersion: 4}, migrationGuard{version: 3,
			columns:     []string{"provider_login_token_sets.erasure_reason"},
			constraints: []string{"provider_login_token_sets.provider_login_token_sets_erasure_check"}}},
	} {
		step.guard.schema = "sso_providers"
		if err := appendEnterpriseMigration(ctx, &history, "sso/postgres", step.source, step.guard); err != nil {
			return migrationHistory{}, err
		}
	}
	return history, nil
}

// UserAnonymizationSSOWorker borrows the initialized primary graph. It owns
// no background work and does not settle the account.
type UserAnonymizationSSOWorker struct{ service UserAnonymizationService }

// UserAnonymizationSSO returns the composed Go worker. It cannot run until
// the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationSSO() (*UserAnonymizationSSOWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.sso == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSSOWorker{service: UserAnonymizationService(f)}, nil
}

// Complete closes the sso consumer for the original scope from trusted
// dispatch: it crypto-erases the user's enterprise token sets, or records
// not_applicable where no sign-in stores them, with the sole signed
// acknowledgement. A hold erases nothing unless the acknowledgement exists.
func (w *UserAnonymizationSSOWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (ssopg.SSOAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return ssopg.SSOAnonymizationResult{}, err
	}
	defer done()
	return native.Complete(call, scope)
}

// AcknowledgementStatus authenticates the original acknowledgement for the
// exact trusted scope, without erasing or signing again.
func (w *UserAnonymizationSSOWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (ssopg.SSOAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return ssopg.SSOAnonymizationResult{}, err
	}
	defer done()
	return native.Status(call, scope)
}

// ApplyToOwner records the original signed acknowledgement for this exact
// scope with the identity owner. It neither erases more nor finalizes the
// account.
func (w *UserAnonymizationSSOWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeSSO, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeSSO{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationSSOWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeSSO, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeSSO{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Status(call, scope))
}

func (w *UserAnonymizationSSOWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeSSOApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.ssoApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.ssoApplication, nil
}

func (w *UserAnonymizationSSOWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *ssopg.SSOAnonymization, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.sso == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.sso, nil
}
