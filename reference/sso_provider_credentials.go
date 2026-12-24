package reference

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderCredentialsConfiguration selects credential rotation for disabled
// static providers in one trusted tenant and organization. The ordinary graph
// selects OIDC; explicit composers select OAuth2 or SAML signing. Authorization
// must observe current native org:sso-credentials authority, including its actor
// epoch and exclusive deadline. IngressKeyID and MaximumReferenceLifetime bind
// the original encrypted ingress, without renewal. Dependencies are borrowed,
// must support bounded concurrent calls and must outlive the graph. This adds
// no provider enablement, raw-secret input, discovery or provider network I/O.
type SSOProviderCredentialsConfiguration struct {
	TenantID                 identity.TenantID
	OrganizationID           string
	PolicyID, KeyReference   string
	IngressKeyID             string
	MaximumReferenceLifetime time.Duration
	Authorization            ssopg.ProviderCredentialsAuthorization
	// EnabledCutover also selects immediate cutover of an already-enabled
	// static provider's installed credential (OIDC or OAuth2 client secret, or
	// SAML SP signing key), without grace or usable predecessor. The route then
	// accepts overlap mode "enabled-immediate"; sign-ins bound to the
	// predecessor are refused after commit and static login profiles must
	// select the successor version and generation. SAML IdP trust is never
	// cut over this way.
	EnabledCutover bool
	// Hooks optionally runs application hooks on credentials-rotate through
	// the kernel prepared-request profile (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

func (SSOProviderCredentialsConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderCredentialsConfiguration(redacted)"))
}
func (SSOProviderCredentialsConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderCredentialsConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderCredentialsState struct {
	scope             SSOProviderCredentialsConfiguration
	pool              *database.Pool
	provider          ssopg.ProviderServiceConfig
	crypto            *envelope.Service
	csrf              []session.CSRFKey
	protocol          string
	samlTrustedOrigin identityhttp.Origin
}

// ComposeStoresWithOAuth2SSOProviderCredentials selects original-browser
// rotation for disabled, explicitly configured generic OAuth2 providers.
// Both native credentials and HTTP selections are required. The ordinary
// graph remains static OIDC. Neither rotation profile contacts the provider.
func ComposeStoresWithOAuth2SSOProviderCredentials(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.SSOProviderCredentials == nil || c.HTTPSSOProviderCredentials == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_sso_provider_credentials"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{ssoProviderCredentialsOAuth2: true})
}

func validateSSOProviderCredentialsSelection(c StoreConfiguration) error {
	n := c.SSOProviderCredentials
	if n == nil {
		return nil
	}
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil ||
		c.Session == nil || c.OTP == nil || c.PasswordSignin == nil || c.Organization == nil ||
		c.PasswordSignin.Native.Transport != password.CookieSignin ||
		!validDirectorySelector(string(n.TenantID)) || !validDirectorySelector(n.OrganizationID) ||
		!validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) ||
		!validDirectorySelector(n.IngressKeyID) || n.MaximumReferenceLifetime <= 0 || nilServerDependency(n.Authorization) {
		return identity.InvalidInputError{Field: "reference_sso_provider_credentials"}
	}
	return nil
}

func composeSSOProviderCredentials(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState) (*ssoProviderCredentialsState, error) {
	return composeSSOProviderCredentialsForProtocol(c, d, crypto, sessions, org, "oidc")
}

func composeSSOProviderCredentialsForProtocol(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, protocol string) (*ssoProviderCredentialsState, error) {
	return composeSSOProviderCredentialsForSelection(c, d, crypto, sessions, org, protocol, "")
}

func composeSSOProviderCredentialsForSelection(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, protocol string, samlOrigin identityhttp.Origin) (*ssoProviderCredentialsState, error) {
	if protocol != "oidc" && protocol != "oauth2" && protocol != "saml" {
		return nil, identity.InvalidInputError{Field: "reference_sso_provider_credentials"}
	}
	if protocol == "saml" {
		if !validReferenceSAMLProviderOrigin(samlOrigin) {
			return nil, identity.InvalidInputError{Field: "reference_sso_provider_credentials"}
		}
	} else if samlOrigin != "" {
		return nil, identity.InvalidInputError{Field: "reference_sso_provider_credentials"}
	}
	if err := validateSSOProviderCredentialsSelection(c); err != nil {
		return nil, err
	}
	if c.SSOProviderCredentials == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_credentials"}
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
	// Per-call native services must retain the original prepared-key history,
	// independent of later edits to the caller's configuration.
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	scope := *c.SSOProviderCredentials
	return &ssoProviderCredentialsState{scope: scope, pool: d.PostgreSQL, crypto: crypto, csrf: slices.Clone(c.Session.CSRFKeys), protocol: protocol, samlTrustedOrigin: samlOrigin, provider: ssopg.ProviderServiceConfig{
		Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
		Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
		LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
		PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
		RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference,
		Hooks: scope.Hooks,
	}}, nil
}

func (s *ssoProviderCredentialsState) ParseProviderCredentialReference(ctx context.Context, wire []byte, binding sso.CredentialReferenceContext) (sso.EncryptedCredentialReference, error) {
	if s == nil || binding.TenantID != string(s.scope.TenantID) || binding.OrganizationID != s.scope.OrganizationID ||
		binding.Protocol != s.protocol || binding.EnvelopeKeyID != s.scope.IngressKeyID ||
		binding.ExpiresAt.Sub(binding.IssuedAt) > s.scope.MaximumReferenceLifetime {
		return sso.EncryptedCredentialReference{}, sso.ErrForbidden
	}
	if ctx == nil || s.provider.MaximumDuration <= 0 {
		return sso.EncryptedCredentialReference{}, sso.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.provider.MaximumDuration)
	defer cancel()
	// Ingress authenticates the unchanged original, including expired ingress.
	// Native preparation alone distinguishes fresh expiry from retained recovery.
	return sso.NewEncryptedCredentialReference(bounded, s.crypto, wire, binding)
}

func (s *ssoProviderCredentialsState) RotateProviderCredentials(ctx context.Context, b ssohttp.ProviderCredentialsRotateBrowser, r ssohttp.ProviderCredentialsRotateRequest) (sso.ProviderCredentialsRotateResult, error) {
	if s == nil || b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrForbidden
	}
	browser := ssopg.ProviderCredentialsBrowserConfig{
		TenantID: b.TenantID, Network: b.Network.String(), OrganizationID: s.scope.OrganizationID,
		Cookie: b.Cookie, CSRF: b.CSRF, CSRFKeys: s.csrf, Authority: s.scope.Authorization,
		IngressKeyID: s.scope.IngressKeyID, MaximumReferenceLifetime: s.scope.MaximumReferenceLifetime,
	}
	request := ssopg.ProviderCredentialsBrowserRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion,
		CredentialReference: r.CredentialReference, OverlapPolicy: r.OverlapPolicy, Key: r.Key}
	if s.protocol == "saml" {
		return s.rotateSAMLProviderCredentials(ctx, browser, request)
	}
	if s.protocol == "oauth2" {
		native, err := ssopg.NewProviderCredentialsOAuth2BrowserService(s.pool, s.provider, browser)
		if err != nil {
			return sso.ProviderCredentialsRotateResult{}, err
		}
		if s.cutsOver(r.OverlapPolicy) {
			if native, err = native.WithEnabledCredentialCutover(); err != nil {
				return sso.ProviderCredentialsRotateResult{}, err
			}
		}
		return native.ProviderCredentialsRotate(ctx, request)
	}
	if s.protocol != "oidc" {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrForbidden
	}
	native, err := ssopg.NewProviderCredentialsBrowserService(s.pool, s.provider, browser)
	if err != nil {
		return sso.ProviderCredentialsRotateResult{}, err
	}
	if s.cutsOver(r.OverlapPolicy) {
		native, err = native.WithEnabledCredentialCutover()
		if err != nil {
			return sso.ProviderCredentialsRotateResult{}, err
		}
	}
	return native.ProviderCredentialsRotate(ctx, request)
}

// cutsOver selects the native aware copy only for a selected composition and
// an enabled-policy request; every other request keeps the ordinary service.
func (s *ssoProviderCredentialsState) cutsOver(policy sso.CredentialOverlapPolicy) bool {
	return s.scope.EnabledCutover && policy.ValidateForEnabledProvider() == nil
}

var _ ssohttp.ProviderCredentialsRotateOwner = (*ssoProviderCredentialsState)(nil)
var _ ssohttp.ProviderCredentialsRotateIngress = (*ssoProviderCredentialsState)(nil)
