package ssohttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const (
	providerRegisterOIDCOperation = "identity.sso.provider.register-oidc"
	providerRegisterOIDCPath      = "/v1/sso/provider/register-oidc"
)

// ProviderRegisterOIDCBrowser preserves the original mapped cookie and separate
// CSRF synchronizer. These are custody, not authentication or org:sso-write proof.
type ProviderRegisterOIDCBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (ProviderRegisterOIDCBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderRegisterOIDCBrowser(redacted)"))
}
func (ProviderRegisterOIDCBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderRegisterOIDCBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderRegisterOIDCRequest contains only the static non-secret registration
// profile and original keyed intent. Issuer must exactly match StaticMetadata.
// Domains remain pending requirements, not verified ownership or sign-in
// permission. Preserve every field and Key across retries. The request borrows
// its domain slice until return; the owner must not retain or mutate that slice.
type ProviderRegisterOIDCRequest struct {
	Issuer         string
	StaticMetadata sso.OIDCStaticMetadata
	Domains        []string
	Mapping        sso.AttributeMapping
	Key            identity.IdempotencyKey
}

func (ProviderRegisterOIDCRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderRegisterOIDCRequest(redacted)"))
}
func (ProviderRegisterOIDCRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderRegisterOIDCRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderRegisterOIDCOwner authenticates original cookie and CSRF custody in
// its fixed trusted tenant/organization, then invokes real native static OIDC
// registration with current org:sso-write authority. Native coordination owns
// stable keyed command/provider identity, atomic effects and retry recovery.
// The protected write/recovery and disclosure boundaries retain native current
// authority checks. Transport admission supplies no principal or permission.
// Calls must honor ctx and support concurrency; no discovery or dispatch is
// authorized by this static registration operation.
type ProviderRegisterOIDCOwner interface {
	RegisterOIDCProvider(context.Context, ProviderRegisterOIDCBrowser, ProviderRegisterOIDCRequest) (sso.ProviderRegisterOidcResult, error)
}

// ProviderRegisterOIDCDiscoveryRequest carries only the original keyed domain
// and mapping selection. The owner selects the approved issuer and discovery
// URL from deployment configuration, never from this request. Domains remain
// pending verification. The owner borrows the domain slice until return.
type ProviderRegisterOIDCDiscoveryRequest struct {
	Domains []string
	Mapping sso.AttributeMapping
	Key     identity.IdempotencyKey
}

func (ProviderRegisterOIDCDiscoveryRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderRegisterOIDCDiscoveryRequest(redacted)"))
}
func (ProviderRegisterOIDCDiscoveryRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderRegisterOIDCDiscoveryRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderRegisterOIDCDiscoveryOwner selects one deployment-approved discovery
// issuer and source for the same fixed organization as the static owner.
// The native owner authenticates the original browser, checks current
// org:sso-write authority before discovery and on recovery, and retains the
// original metadata snapshot through the existing keyed coordinator. Calls
// honor ctx and support concurrency. The transport grants no egress authority.
type ProviderRegisterOIDCDiscoveryOwner interface {
	RegisterDiscoveredOIDCProvider(context.Context, ProviderRegisterOIDCBrowser, ProviderRegisterOIDCDiscoveryRequest) (sso.ProviderRegisterOidcResult, error)
}

// ProviderRegisterOIDCAdminRate enters the shared canonical rate.admin counters
// with the current primary session user, never a caller-selected actor. It must
// fail closed when unavailable. Retry-After is valid only with ErrRateLimited.
type ProviderRegisterOIDCAdminRate interface {
	Configured() bool
	AdmitProviderRegisterOIDC(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderRegisterOIDCConfig opts into only static OIDC browser registration.
// Sessions must read current primary authority. TrustedOrganizationID must
// equal the native owner's fixed organization and cannot be request-selected.
// Origins are exact mapped HTTPS origins; bearer and Referer fallbacks are
// forbidden. Dependencies remain caller-owned, live and concurrency-safe for
// the handler's lifetime. Construction performs no provider IO or native work.
type ProviderRegisterOIDCConfig struct {
	Network               identityhttp.NetworkConfig
	TrustedOrigins        []identityhttp.Origin
	Cookie                session.CookiePolicy
	Sessions              *session.SessionService
	AdminRate             ProviderRegisterOIDCAdminRate
	Owner                 ProviderRegisterOIDCOwner
	TrustedOrganizationID string
	Now                   func() time.Time
	MaximumDuration       time.Duration
}

type providerRegisterOIDCSelection struct {
	request    ProviderRegisterOIDCRequest
	discovered *ProviderRegisterOIDCDiscoveryRequest
}

// NewProviderRegisterOIDCFeature selects only the canonical keyed static OIDC
// registration operation and closed wire. It adds no discovery, credential,
// enablement, domain verification or sign-in operation.
func NewProviderRegisterOIDCFeature(c ProviderRegisterOIDCConfig) (identityhttp.Feature, error) {
	return newProviderRegisterOIDCFeature(c, nil)
}

// NewProviderRegisterOIDCFeatureWithDiscovery explicitly adds a discovered
// body variant to the existing static operation, not a second route. Both
// variants use the original cookie, CSRF, operation key and administrative
// quota. This constructor does no discovery or native work.
func NewProviderRegisterOIDCFeatureWithDiscovery(c ProviderRegisterOIDCConfig, discovery ProviderRegisterOIDCDiscoveryOwner) (identityhttp.Feature, error) {
	if !configuredOwner(discovery) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newProviderRegisterOIDCFeature(c, discovery)
}

func newProviderRegisterOIDCFeature(c ProviderRegisterOIDCConfig, discovery ProviderRegisterOIDCDiscoveryOwner) (identityhttp.Feature, error) {
	if !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newProviderRegistrationFeature(providerRegistrationHTTPConfig{
		network: c.Network, origins: c.TrustedOrigins, cookie: c.Cookie, sessions: c.Sessions,
		organization: c.TrustedOrganizationID, now: c.Now, duration: c.MaximumDuration,
	}, providerRegistrationOperation[providerRegisterOIDCSelection]{
		id: providerRegisterOIDCOperation, path: providerRegisterOIDCPath, protocol: "oidc",
		admit: c.AdminRate.AdmitProviderRegisterOIDC,
		wire: func(cookie string) *identityhttp.WireOperation {
			return providerRegisterOIDCWire(cookie, discovery != nil)
		},
		decode: func(body map[string]json.RawMessage, key identity.IdempotencyKey) (providerRegisterOIDCSelection, error) {
			if _, hasMode := body["mode"]; hasMode && discovery != nil {
				request, err := providerRegisterOIDCDiscoveryDecode(body, key)
				return providerRegisterOIDCSelection{discovered: &request}, err
			}
			request, err := providerRegisterOIDCDecode(body, key)
			return providerRegisterOIDCSelection{request: request}, err
		},
		register: func(ctx context.Context, browser ProviderRegisterOIDCBrowser, selected providerRegisterOIDCSelection) (providerRegistrationResult, error) {
			if selected.discovered != nil {
				out, err := discovery.RegisterDiscoveredOIDCProvider(ctx, browser, *selected.discovered)
				return providerRegistrationResult(out), err
			}
			out, err := c.Owner.RegisterOIDCProvider(ctx, browser, selected.request)
			return providerRegistrationResult(out), err
		},
		bindings: func(selected providerRegisterOIDCSelection) ([]string, sso.AttributeMapping) {
			if selected.discovered != nil {
				return selected.discovered.Domains, selected.discovered.Mapping
			}
			return selected.request.Domains, selected.request.Mapping
		},
	})
}

func providerRegisterOIDCDecode(body map[string]json.RawMessage, key identity.IdempotencyKey) (ProviderRegisterOIDCRequest, error) {
	var request ProviderRegisterOIDCRequest
	invalid := func() (ProviderRegisterOIDCRequest, error) {
		return ProviderRegisterOIDCRequest{}, identityhttp.ErrInvalidInput
	}
	if len(body) != 4 || !providerUpdateString(body, "issuer", &request.Issuer, true) || key == (identity.IdempotencyKey{}) {
		return invalid()
	}
	var metadata map[string]json.RawMessage
	if json.Unmarshal(body["staticMetadata"], &metadata) != nil || len(metadata) != 4 {
		return invalid()
	}
	var spec sso.OIDCStaticMetadataSpec
	for _, field := range []struct {
		name   string
		target *string
	}{{"issuer", &spec.Issuer}, {"authorizationEndpoint", &spec.AuthorizationEndpoint}, {"tokenEndpoint", &spec.TokenEndpoint}, {"jwksURI", &spec.JWKSURI}} {
		if !providerUpdateString(metadata, field.name, field.target, true) {
			return invalid()
		}
	}
	if spec.Issuer != request.Issuer {
		return invalid()
	}
	var err error
	request.StaticMetadata, err = sso.NewOIDCStaticMetadata(spec)
	if err != nil {
		return invalid()
	}
	request.Domains, request.Mapping, err = providerRegistrationFields(body)
	if err != nil {
		return invalid()
	}
	request.Key = key
	return request, nil
}

func providerRegisterOIDCDiscoveryDecode(body map[string]json.RawMessage, key identity.IdempotencyKey) (ProviderRegisterOIDCDiscoveryRequest, error) {
	var mode string
	if len(body) != 3 || key == (identity.IdempotencyKey{}) || !providerUpdateString(body, "mode", &mode, true) || mode != "discovery" {
		return ProviderRegisterOIDCDiscoveryRequest{}, identityhttp.ErrInvalidInput
	}
	domains, mapping, err := providerRegistrationFields(body)
	if err != nil {
		return ProviderRegisterOIDCDiscoveryRequest{}, err
	}
	return ProviderRegisterOIDCDiscoveryRequest{Domains: domains, Mapping: mapping, Key: key}, nil
}

func providerRegistrationFields(body map[string]json.RawMessage) ([]string, sso.AttributeMapping, error) {
	invalid := func() ([]string, sso.AttributeMapping, error) {
		return nil, sso.AttributeMapping{}, identityhttp.ErrInvalidInput
	}
	var domains []string
	var mapping map[string]json.RawMessage
	if json.Unmarshal(body["domains"], &domains) != nil || len(domains) < 1 || len(domains) > 128 || json.Unmarshal(body["mapping"], &mapping) != nil {
		return invalid()
	}
	seen := make(map[string]bool, len(domains))
	for _, domain := range domains {
		canonical, err := organization.CanonicalDomain(domain)
		if err != nil || canonical != domain || seen[domain] {
			return invalid()
		}
		seen[domain] = true
	}
	var mappingSpec sso.AttributeMappingSpec
	want := 2
	for _, field := range []struct {
		name     string
		target   *string
		required bool
	}{{"subjectClaim", &mappingSpec.SubjectClaim, true}, {"emailClaim", &mappingSpec.EmailClaim, false}, {"verifiedEmailClaim", &mappingSpec.VerifiedEmailClaim, false}, {"displayNameClaim", &mappingSpec.DisplayNameClaim, false}} {
		if !field.required {
			if _, present := mapping[field.name]; present {
				want++
			}
		}
		if !providerUpdateString(mapping, field.name, field.target, field.required) {
			return invalid()
		}
	}
	if len(mapping) != want || json.Unmarshal(mapping["version"], &mappingSpec.Version) != nil {
		return invalid()
	}
	attributes, err := sso.NewAttributeMapping(mappingSpec)
	if err != nil {
		return invalid()
	}
	return domains, attributes, nil
}
