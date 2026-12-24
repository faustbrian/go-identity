package reference

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderDeletionConfiguration binds native deletion admission to one
// trusted tenant and organization. Deletion contains the real current policy
// owner, complete native nine-consumer contracts and original cascade deadline;
// contracts are not acknowledgements or evidence of cleanup. Dependencies are
// borrowed, concurrency-safe and must outlive the graph. This selects no route,
// terminal reconciler, external provider call or retry-after-rollback operation.
// First commit DirectoryRoleInventoryExpand through
// ComposeStoresWithDirectoryProviderSourceAdoption with deletion unselected.
// Then apply the remaining selected validation and admission histories before
// initializing the deletion graph.
type SSOProviderDeletionConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
	Deletion               ssopg.ProviderDeletionConfig
	// Session selects only the named provider's Go-only session continuation
	// and freezes its source manifest at original browser admission. Its
	// original OIDC/OAuth2 SP graph must be co-selected for the same scope.
	// Nil retains the existing admission profile and exposes no continuation.
	Session           *ssopg.ProviderDeletionSessionAcknowledgementConfig
	SessionProviderID sso.ProviderID
	// Hooks optionally runs application hooks directly on provider delete,
	// with read-only operation, protocol, provider and organization fields
	// (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

func (SSOProviderDeletionConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionConfiguration(redacted)"))
}
func (SSOProviderDeletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionState struct {
	scope    SSOProviderDeletionConfiguration
	pool     *database.Pool
	provider ssopg.ProviderServiceConfig
	csrf     []session.CSRFKey
}

func validateSSOProviderDeletionSelection(c StoreConfiguration, n *SSOProviderDeletionConfiguration) error {
	if n == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion"}
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil ||
		c.Session == nil || c.OTP == nil || c.PasswordSignin == nil || c.Organization == nil ||
		c.PasswordSignin.Native.Transport != password.CookieSignin ||
		!validDirectorySelector(string(n.TenantID)) || !validDirectorySelector(n.OrganizationID) ||
		!validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) || nilServerDependency(n.Deletion.Authorization) {
		return invalid
	}
	// This is the complete admission manifest selected by the native
	// WithProviderDeletion contract. Missing consumers must stay pending, not
	// disappear from an otherwise valid-looking Reference configuration.
	consumers := [...]string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"}
	if len(n.Deletion.ConsumerContracts) != len(consumers) || n.Deletion.MaximumCascadeDuration < time.Hour || n.Deletion.MaximumCascadeDuration > 30*24*time.Hour || n.Deletion.MaximumCascadeDuration%time.Microsecond != 0 {
		return invalid
	}
	for _, consumer := range consumers {
		contract := n.Deletion.ConsumerContracts[consumer]
		if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) {
			return invalid
		}
	}
	return validateSSOProviderDeletionSessionSelection(c, n)
}

func snapshotSSOProviderDeletionConfiguration(n *SSOProviderDeletionConfiguration) SSOProviderDeletionConfiguration {
	scope := *n
	scope.Deletion.ConsumerContracts = maps.Clone(n.Deletion.ConsumerContracts)
	if n.Session != nil {
		signing := *n.Session
		signing.Keys = maps.Clone(n.Session.Keys)
		scope.Session = &signing
	}
	return scope
}

func composeSSOProviderDeletion(c StoreConfiguration, selected *SSOProviderDeletionConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState) (*ssoProviderDeletionState, error) {
	if err := validateSSOProviderDeletionSelection(c, selected); err != nil {
		return nil, err
	}
	if selected == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion"}
	if d.PostgreSQL == nil || crypto == nil || sessions == nil || sessions.cookie == nil || org == nil || len(c.Session.CSRFKeys) < 1 || len(c.Session.CSRFKeys) > 4 {
		return nil, invalid
	}
	lookup := make(map[uint32]session.DigestKey, len(c.Session.Native.Validation.LookupKeys))
	probe, _ := session.ParseToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	for _, key := range c.Session.Native.Validation.LookupKeys {
		digest, err := probe.Digest(key, "validation")
		if _, exists := lookup[digest.KeyVersion]; err != nil || exists {
			return nil, invalid
		}
		lookup[digest.KeyVersion] = key
	}
	counters, err := riskpg.NewRepository(c.Organization.Counters)
	if err != nil {
		return nil, invalid
	}
	execution := c.Session.Native.Execution
	coordinator, query := c.OTP.Coordinator, c.OTP.RequestKeys.Policy
	// Per-call native browser owners retain the original prepared-key history;
	// later caller configuration edits must not change deletion recovery custody.
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	scope := snapshotSSOProviderDeletionConfiguration(selected)
	return &ssoProviderDeletionState{scope: scope, pool: d.PostgreSQL, csrf: slices.Clone(c.Session.CSRFKeys), provider: ssopg.ProviderServiceConfig{
		Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
		Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
		LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
		PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
		RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference,
		Hooks: scope.Hooks,
	}}, nil
}

func (s *ssoProviderDeletionState) DeleteProvider(ctx context.Context, b ssohttp.ProviderDeleteBrowser, r sso.ProviderDeleteRequest) (sso.ProviderDeleteResult, error) {
	if s == nil || b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return sso.ProviderDeleteResult{}, sso.ErrForbidden
	}
	if s.scope.Session != nil && r.ProviderID != string(s.scope.SessionProviderID) {
		return sso.ProviderDeleteResult{}, sso.ErrForbidden
	}
	native, err := ssopg.NewProviderDeletionBrowserService(s.pool, s.provider, ssopg.ProviderDeletionBrowserConfig{
		TenantID: b.TenantID, Network: b.Network.String(), OrganizationID: s.scope.OrganizationID,
		Cookie: b.Cookie, CSRF: b.CSRF, CSRFKeys: s.csrf, Deletion: s.scope.Deletion,
	})
	if err != nil {
		return sso.ProviderDeleteResult{}, err
	}
	if s.scope.Session != nil {
		native, err = native.WithProviderDeletionSessionSourceManifest()
		if err != nil {
			return sso.ProviderDeleteResult{}, err
		}
	}
	return native.ProviderDelete(ctx, r)
}

var _ ssohttp.ProviderDeleteOwner = (*ssoProviderDeletionState)(nil)
