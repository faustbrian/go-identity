package reference

import (
	"context"
	"fmt"
	"maps"
	"time"

	identity "github.com/faustbrian/go-identity"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// DirectoryProviderSourceAdoptionConfiguration binds explicit projection-only
// adoption to one tenant and organization. Authorization supplies fresh native
// org:sso-write evidence on every invocation, including exact-key recovery.
// This selects no browser administration, HTTP route, ingestion or backfill.
type DirectoryProviderSourceAdoptionConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
	Authorization          ssopg.ProviderUpdateAuthorization
}

// ComposeStoresWithDirectoryProviderSourceAdoption selects the native provider
// source histories without requiring directory ingestion or enterprise sign-in.
// Apply Expand and Validate separately. Only Validate with explicit adoption
// configuration exposes the Go handle after composition. Nil configuration
// retains the history while withholding adoption. Ordinary ComposeStores is
// unchanged and does not accept an adoption configuration.
//
// Construction performs no I/O, migrations, provider transition or backfill.
// Adoption requires an actual password bearer session; browser sessions are not
// converted or relabeled. Callers supply the original native idempotency key.
func ComposeStoresWithDirectoryProviderSourceAdoption(c StoreConfiguration, d ReferenceDependencies, phase DirectoryRoleInventorySchema) (StoreSet, error) {
	if !phase.valid() {
		return StoreSet{}, invalidDirectoryProviderSourceAdoption()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{directoryProviderSourceAdoption: phase})
}

func invalidDirectoryProviderSourceAdoption() error {
	return identity.InvalidInputError{Field: "reference_directory_provider_source_adoption"}
}

type directoryProviderSourceAdoptionState struct {
	scope    DirectoryProviderSourceAdoptionConfiguration
	pool     *database.Pool
	provider ssopg.ProviderServiceConfig
	schema   DirectoryRoleInventorySchema
}

func composeDirectoryProviderSourceAdoption(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState) (*directoryProviderSourceAdoptionState, error) {
	if c.DirectoryProviderSourceAdoption == nil {
		return nil, nil
	}
	scope := *c.DirectoryProviderSourceAdoption
	if d.PostgreSQL == nil || crypto == nil || sessions == nil || org == nil ||
		c.Session == nil || c.OTP == nil || c.PasswordSignin == nil || c.Organization == nil ||
		!validDirectorySelector(string(scope.TenantID)) || !validDirectorySelector(scope.OrganizationID) ||
		!validDirectorySelector(scope.PolicyID) || !validDirectorySelector(scope.KeyReference) || nilServerDependency(scope.Authorization) {
		return nil, invalidDirectoryProviderSourceAdoption()
	}
	lookup := make(map[uint32]session.DigestKey, len(c.Session.Native.Validation.LookupKeys))
	probe, _ := session.ParseToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	for _, key := range c.Session.Native.Validation.LookupKeys {
		digest, err := probe.Digest(key, "validation")
		if _, exists := lookup[digest.KeyVersion]; err != nil || exists {
			return nil, invalidDirectoryProviderSourceAdoption()
		}
		lookup[digest.KeyVersion] = key
	}
	counters, err := riskpg.NewRepository(c.Organization.Counters)
	if err != nil {
		return nil, invalidDirectoryProviderSourceAdoption()
	}
	execution := c.Session.Native.Execution
	coordinator, query := c.OTP.Coordinator, c.OTP.RequestKeys.Policy
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	return &directoryProviderSourceAdoptionState{
		scope: scope, pool: d.PostgreSQL,
		provider: ssopg.ProviderServiceConfig{
			Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
			Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
			LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
			PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
			RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference,
		},
	}, nil
}

// DirectoryProviderSourceAdoptionService borrows the initialized graph's native
// adoption owner. It retains no caller credentials, installs no routes or jobs,
// and shares the graph's cancellation and shutdown lifetime. Independent calls
// are concurrency-safe.
type DirectoryProviderSourceAdoptionService struct{ state *storeState }

// DirectoryProviderSourceAdoption returns the explicit validated Go selection.
// A schema-only or expansion selection never exposes an adoption handle.
// This performs no I/O; invocation additionally requires initialization.
func (f FeatureSet) DirectoryProviderSourceAdoption() (*DirectoryProviderSourceAdoptionService, error) {
	if f.state == nil {
		return nil, invalidDirectoryProviderSourceAdoption()
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	native := f.state.features.directoryProviderSourceAdoption
	if native == nil || native.schema != DirectoryRoleInventoryValidate {
		return nil, identity.UnavailableError{}
	}
	return &DirectoryProviderSourceAdoptionService{state: f.state}, nil
}

// Adopt projects only a missing source for the exact existing enabled provider.
// Authentication and network are trusted caller inputs, not adopted authority.
// The native owner validates the actual bearer and current configured-organization
// authority, locks exact provider/mapping versions and owns atomic effects.
// Reuse the original request and key after an unknown outcome; a fresh key for
// an existing source conflicts. Historical recovery does not prove current
// eligibility. This never updates or disables the provider, assigns roles,
// revives a source or repairs drift.
func (s *DirectoryProviderSourceAdoptionService) Adopt(ctx context.Context, authentication organization.Authentication, network string, request ssopg.ProviderRoleSourceAdoptionRequest) (ssopg.ProviderRoleSourceAdoptionResult, error) {
	if s == nil || s.state == nil {
		return ssopg.ProviderRoleSourceAdoptionResult{}, invalidDirectoryProviderSourceAdoption()
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, authentication.TenantID)
	if err != nil {
		return ssopg.ProviderRoleSourceAdoptionResult{}, err
	}
	defer done()
	native := s.state.features.directoryProviderSourceAdoption
	if native == nil || native.schema != DirectoryRoleInventoryValidate {
		return ssopg.ProviderRoleSourceAdoptionResult{}, identity.UnavailableError{}
	}
	if authentication.TenantID != native.scope.TenantID {
		return ssopg.ProviderRoleSourceAdoptionResult{}, sso.ErrForbidden
	}
	provider, err := ssopg.NewProviderService(native.pool, native.provider, authentication, network)
	if err != nil {
		return ssopg.ProviderRoleSourceAdoptionResult{}, err
	}
	provider, err = provider.ForOrganization(native.scope.OrganizationID)
	if err != nil {
		return ssopg.ProviderRoleSourceAdoptionResult{}, err
	}
	adoption, err := ssopg.NewProviderRoleSourceAdoptionService(provider, native.scope.Authorization)
	if err != nil {
		return ssopg.ProviderRoleSourceAdoptionResult{}, err
	}
	return adoption.Adopt(bounded, request)
}

func (DirectoryProviderSourceAdoptionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "reference.DirectoryProviderSourceAdoptionConfiguration(redacted)")
}
func (DirectoryProviderSourceAdoptionService) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "reference.DirectoryProviderSourceAdoptionService(redacted)")
}
func (DirectoryProviderSourceAdoptionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryProviderSourceAdoptionConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryProviderSourceAdoptionService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryProviderSourceAdoptionService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
