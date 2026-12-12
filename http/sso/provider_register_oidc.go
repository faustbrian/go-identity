package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const (
	providerRegisterOIDCOperation = "identity.sso.provider.register-oidc"
	providerRegisterOIDCPath      = "/v1/sso/provider/register-oidc"
	// Canonical HTTP synchronizers retain the original session-issuance bound,
	// independently of the native owner's shorter current-authority lease.
	providerRegisterOIDCCSRFMaximumAge = 24 * time.Hour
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

type providerRegisterOIDCHTTP struct {
	config    ProviderRegisterOIDCConfig
	discovery ProviderRegisterOIDCDiscoveryOwner
	network   *identityhttp.NetworkResolver
	decoder   *identityhttp.RequestDecoder
	csrf      *identityhttp.CSRFDecoder
	cookie    string
}

type providerRegisterOIDCHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderRegisterOIDCBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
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
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if !c.Sessions.Configured() || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) || !validProviderID(c.TrustedOrganizationID) || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || len(c.Network.TenantHosts) == 0 {
		return invalid()
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return invalid()
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return invalid()
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return invalid()
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return invalid()
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return invalid()
	}
	h := providerRegisterOIDCHTTP{config: c, discovery: discovery, network: network, decoder: decoder, csrf: csrf, cookie: cookie.Name}
	handler, err := h.pipeline()
	if err != nil {
		return invalid()
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: providerRegisterOIDCOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: providerRegisterOIDCCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		return invalid()
	}
	op.Wire = providerRegisterOIDCWire(cookie.Name, discovery != nil)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}

func (h providerRegisterOIDCHTTP) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerRegisterOIDCHTTPState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s providerRegisterOIDCHTTPState) (providerRegisterOIDCHTTPState, error) {
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(providerRegisterOIDCCSRFMaximumAge)) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s providerRegisterOIDCHTTPState) error {
			retry, err := h.config.AdminRate.AdmitProviderRegisterOIDC(r.Context(), s.facts, providerRegisterOIDCOperation, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return discoveryRateDenial{retry: retry}
			}
			if err != nil || s.read.ValidateAt(h.config.Now()) != nil {
				return sso.ErrUnavailable
			}
			return nil
		}, Handle: h.execute,
	})
}

func (h providerRegisterOIDCHTTP) decode(r *http.Request) (providerRegisterOIDCHTTPState, error) {
	var s providerRegisterOIDCHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != providerRegisterOIDCPath || r.URL.EscapedPath() != providerRegisterOIDCPath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !discoveryHeadersAllowed(r, facts) {
		return s, sso.ErrForbidden
	}
	if _, _, err = h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	cookie, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return s, sso.ErrForbidden
	}
	token, err := session.ParseToken(cookie.Token())
	if err != nil {
		return s, sso.ErrForbidden
	}
	s.credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, sso.ErrForbidden
	}
	s.facts = facts
	s.browser = ProviderRegisterOIDCBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if _, hasMode := body["mode"]; hasMode && h.discovery != nil {
		discovered, err := providerRegisterOIDCDiscoveryDecode(body, key)
		if err != nil {
			return s, err
		}
		s.discovered = &discovered
		return s, nil
	}
	s.request, err = providerRegisterOIDCDecode(body, key)
	return s, err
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
	request.Domains, request.Mapping, err = providerRegisterOIDCFields(body)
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
	domains, mapping, err := providerRegisterOIDCFields(body)
	if err != nil {
		return ProviderRegisterOIDCDiscoveryRequest{}, err
	}
	return ProviderRegisterOIDCDiscoveryRequest{Domains: domains, Mapping: mapping, Key: key}, nil
}

func providerRegisterOIDCFields(body map[string]json.RawMessage) ([]string, sso.AttributeMapping, error) {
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

func (h providerRegisterOIDCHTTP) execute(w http.ResponseWriter, r *http.Request, s providerRegisterOIDCHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	var out sso.ProviderRegisterOidcResult
	var err error
	if s.discovered != nil {
		out, err = h.discovery.RegisterDiscoveredOIDCProvider(r.Context(), s.browser, *s.discovered)
	} else {
		out, err = h.config.Owner.RegisterOIDCProvider(r.Context(), s.browser, s.request)
	}
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !providerRegisterOIDCResultValid(s, out, h.config.TrustedOrganizationID) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	p := out.Provider
	writeDiscoveryJSON(w, http.StatusOK, providerRegisterOIDCResponse{p.ID, p.Version, p.Enabled, p.MappingVersion, out.VerificationRequirementCount, directoryCompletion{out.Completion.Binding.CommandID, "committed"}})
}

func providerRegisterOIDCResultValid(s providerRegisterOIDCHTTPState, out sso.ProviderRegisterOidcResult, organizationID string) bool {
	p, receipt := out.Provider, out.Completion
	domains, attributes := s.request.Domains, s.request.Mapping
	if s.discovered != nil {
		domains, attributes = s.discovered.Domains, s.discovered.Mapping
	}
	mapping, err := attributes.Spec()
	if err != nil || !validProviderID(p.ID) || p.OrganizationID != organizationID || p.Protocol != "oidc" || p.Enabled || p.Version != 1 || p.MappingVersion != mapping.Version || len(p.VerifiedDomains) != 0 || out.VerificationRequirementCount != uint32(len(domains)) {
		return false
	}
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return false
	}
	b, feature := receipt.Binding, receipt.Feature
	return feature.Operation.Owner == "sso" && b.OperationID == providerRegisterOIDCOperation && b.ActorKind == authorization.SubjectUser && b.TenantID == s.browser.TenantID && b.UserID == s.user && b.ActorID == identity.ActorID(s.user) && b.RecordID == p.ID && feature.BeforeVersion == 0 && feature.AfterVersion == 1
}

type providerRegisterOIDCResponse struct {
	ProviderID                   string              `json:"providerID"`
	Version                      uint64              `json:"version"`
	Enabled                      bool                `json:"enabled"`
	MappingVersion               uint64              `json:"mappingVersion"`
	VerificationRequirementCount uint32              `json:"verificationRequirementCount"`
	Completion                   directoryCompletion `json:"completion"`
}
