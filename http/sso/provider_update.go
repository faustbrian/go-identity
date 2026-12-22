package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

const (
	providerUpdateOperation = "identity.sso.provider.update"
	providerUpdatePath      = "/v1/sso/provider/update"
	// Canonical HTTP session synchronizers are limited to the original session
	// issuance plus 24 hours, independently of the native current-authority lease.
	providerUpdateCSRFMaximumAge = 24 * time.Hour
)

// ProviderUpdateBrowser carries original cookie/CSRF custody and mapped tenant
// facts, not an authenticated principal or org:sso-write authorization proof.
type ProviderUpdateBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (ProviderUpdateBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderUpdateBrowser(redacted)"))
}
func (ProviderUpdateBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderUpdateBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderUpdateRequest replaces only selected static non-secret endpoints and
// a complete mapping on an expressly disabled provider. Preserve every field
// and Key across retries. The native owner establishes stable command identity;
// neither a caller command ID nor an organization/actor override is accepted.
type ProviderUpdateRequest struct {
	ProviderID      string
	ExpectedVersion uint64
	Configuration   sso.TypedProviderConfiguration
	Mapping         sso.AttributeMapping
	Key             identity.IdempotencyKey
}

// ProviderUpdateOwner authenticates the original cookie and synchronizer and
// retains the trusted organization binding. It must invoke the real native
// provider update, checking current org:sso-write, original session custody,
// expected provider/mapping versions and immutable issuer/subject policy at
// the protected write/recovery boundary. Transport session/rate checks never
// replace these checks. Calls must honor ctx and support concurrent requests.
type ProviderUpdateOwner interface {
	UpdateProvider(context.Context, ProviderUpdateBrowser, ProviderUpdateRequest) (sso.ProviderUpdateResult, error)
}

// ProviderUpdateAdminRate enters the shared canonical rate.admin budget. It
// must share its counters with other administrative operations, fail closed
// when unavailable, and return Retry-After only with ErrRateLimited. The user
// is from the current primary session, never caller-selected JSON.
type ProviderUpdateAdminRate interface {
	Configured() bool
	AdmitProviderUpdate(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderUpdateConfig opts into only static disabled-provider update. Sessions
// must read current primary authority, not a cached positive model. Borrowed
// dependencies must outlive the handler and support concurrent calls. Origins
// are exact mapped HTTPS origins; bearer and Referer fallbacks are forbidden.
type ProviderUpdateConfig struct {
	Network         identityhttp.NetworkConfig
	TrustedOrigins  []identityhttp.Origin
	Cookie          session.CookiePolicy
	Sessions        *session.SessionService
	AdminRate       ProviderUpdateAdminRate
	Owner           ProviderUpdateOwner
	Now             func() time.Time
	MaximumDuration time.Duration
	// SAML additionally accepts the static SAML profile, which carries only
	// the IdP HTTP-Redirect endpoint, and lists it in the published schema.
	// The owner must select native SAML update for the trusted SP origin.
	SAML bool
}

type providerUpdateHTTP struct {
	config  ProviderUpdateConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

type providerUpdateHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderUpdateBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    ProviderUpdateRequest
	protocol   string
}

// NewProviderUpdateFeature selects the exact canonical keyed browser operation
// and closed OpenAPI wire. It performs no native work or provider network I/O.
// It adds no credential lifecycle, enablement, discovery or SAML update route.
func NewProviderUpdateFeature(c ProviderUpdateConfig) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if !c.Sessions.Configured() || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || len(c.Network.TenantHosts) == 0 {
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
	h := providerUpdateHTTP{c, network, decoder, csrf, cookie.Name}
	handler, err := h.pipeline()
	if err != nil {
		return invalid()
	}
	// #nosec G101 -- CSRF header name and policy, not a credential.
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: providerUpdateOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: providerUpdateCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		return invalid()
	}
	op.Wire = providerUpdateWire(cookie.Name, c.SAML)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}

func (h providerUpdateHTTP) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerUpdateHTTPState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s providerUpdateHTTPState) (providerUpdateHTTPState, error) {
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(providerUpdateCSRFMaximumAge)) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s providerUpdateHTTPState) error {
			retry, err := h.config.AdminRate.AdmitProviderUpdate(r.Context(), s.facts, providerUpdateOperation, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return discoveryRateDenial{retry: retry}
			}
			if err != nil || s.read.ValidateAt(h.config.Now()) != nil {
				return sso.ErrUnavailable
			}
			return nil
		},
		Handle: h.execute,
	})
}

func (h providerUpdateHTTP) decode(r *http.Request) (providerUpdateHTTPState, error) {
	var s providerUpdateHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != providerUpdatePath || r.URL.EscapedPath() != providerUpdatePath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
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
	s.browser = ProviderUpdateBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.request, s.protocol, err = providerUpdateDecodeSelected(body, key, h.config.SAML)
	return s, err
}

func providerUpdateDecode(body map[string]json.RawMessage, key identity.IdempotencyKey) (ProviderUpdateRequest, string, error) {
	return providerUpdateDecodeSelected(body, key, false)
}

func providerUpdateDecodeSelected(body map[string]json.RawMessage, key identity.IdempotencyKey, samlSelected bool) (ProviderUpdateRequest, string, error) {
	var r ProviderUpdateRequest
	invalid := func() (ProviderUpdateRequest, string, error) {
		return ProviderUpdateRequest{}, "", identityhttp.ErrInvalidInput
	}
	if len(body) != 4 || json.Unmarshal(body["providerID"], &r.ProviderID) != nil || !directoryProviderID(sso.ProviderID(r.ProviderID)) || json.Unmarshal(body["expectedVersion"], &r.ExpectedVersion) != nil || r.ExpectedVersion == 0 || r.ExpectedVersion == math.MaxUint64 {
		return invalid()
	}
	var configuration, mapping map[string]json.RawMessage
	if json.Unmarshal(body["configuration"], &configuration) != nil || json.Unmarshal(body["mapping"], &mapping) != nil {
		return invalid()
	}
	var protocol string
	if !providerUpdateString(configuration, "protocol", &protocol, true) {
		return invalid()
	}
	var err error
	switch protocol {
	case "oidc":
		var spec sso.OIDCStaticMetadataSpec
		if len(configuration) != 5 || !providerUpdateString(configuration, "issuer", &spec.Issuer, true) || !providerUpdateString(configuration, "authorizationEndpoint", &spec.AuthorizationEndpoint, true) || !providerUpdateString(configuration, "tokenEndpoint", &spec.TokenEndpoint, true) || !providerUpdateString(configuration, "jwksURI", &spec.JWKSURI, true) {
			return invalid()
		}
		var metadata sso.OIDCStaticMetadata
		metadata, err = sso.NewOIDCStaticMetadata(spec)
		if err == nil {
			r.Configuration, err = sso.NewStaticOIDCProviderConfiguration(metadata)
		}
	case "oauth2":
		want := 4
		if _, present := configuration["revocationEndpoint"]; present {
			want++
		}
		if len(configuration) != want {
			return invalid()
		}
		var spec sso.StaticOAuth2ProviderConfiguration
		for _, field := range []struct {
			name     string
			target   *url.URL
			required bool
		}{{"authorizationEndpoint", &spec.AuthorizationEndpoint, true}, {"tokenEndpoint", &spec.TokenEndpoint, true}, {"identityEndpoint", &spec.IdentityEndpoint, true}, {"revocationEndpoint", &spec.RevocationEndpoint, false}} {
			var value string
			if !providerUpdateString(configuration, field.name, &value, field.required) {
				return invalid()
			}
			if value == "" && !field.required {
				if _, present := configuration[field.name]; present {
					return invalid()
				}
				continue
			}
			if len(value) > 4096 {
				return invalid()
			}
			parsed, parseErr := url.Parse(value)
			if parseErr != nil {
				return invalid()
			}
			*field.target = *parsed
		}
		r.Configuration, err = sso.NewStaticOAuth2ProviderConfiguration(spec)
	case "saml":
		var spec sso.StaticSAMLProviderConfiguration
		if !samlSelected || len(configuration) != 2 || !providerUpdateString(configuration, "redirectEndpoint", &spec.RedirectEndpoint, true) {
			return invalid()
		}
		r.Configuration, err = sso.NewStaticSAMLProviderConfiguration(spec)
	default:
		return invalid()
	}
	if err != nil {
		return invalid()
	}
	var spec sso.AttributeMappingSpec
	want := 2
	for _, field := range []struct {
		name     string
		target   *string
		required bool
	}{{"subjectClaim", &spec.SubjectClaim, true}, {"emailClaim", &spec.EmailClaim, false}, {"verifiedEmailClaim", &spec.VerifiedEmailClaim, false}, {"displayNameClaim", &spec.DisplayNameClaim, false}} {
		if !field.required {
			if _, present := mapping[field.name]; present {
				want++
			}
		}
		if !providerUpdateString(mapping, field.name, field.target, field.required) {
			return invalid()
		}
	}
	if len(mapping) != want || json.Unmarshal(mapping["version"], &spec.Version) != nil {
		return invalid()
	}
	r.Mapping, err = sso.NewAttributeMapping(spec)
	if err != nil {
		return invalid()
	}
	r.Key = key
	return r, protocol, nil
}

func providerUpdateString(fields map[string]json.RawMessage, name string, target *string, required bool) bool {
	raw, present := fields[name]
	if !present {
		return !required
	}
	if string(raw) == "null" || json.Unmarshal(raw, target) != nil {
		return false
	}
	return !required || *target != ""
}

func (h providerUpdateHTTP) execute(w http.ResponseWriter, r *http.Request, s providerUpdateHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.config.Owner.UpdateProvider(r.Context(), s.browser, s.request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !providerUpdateResultValid(s, out) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, providerUpdateResponse{out.Provider.ID, out.Provider.Version, out.Provider.MappingVersion, directoryCompletion{out.Completion.Binding.CommandID, "committed"}})
}

func providerUpdateResultValid(s providerUpdateHTTPState, out sso.ProviderUpdateResult) bool {
	p, b, receipt := out.Provider, out.Completion.Binding, out.Completion
	mapping, err := s.request.Mapping.Spec()
	if err != nil || p.ID != s.request.ProviderID || !directoryProviderID(sso.ProviderID(p.OrganizationID)) || p.Protocol != s.protocol || p.Enabled || len(p.VerifiedDomains) != 0 || p.EnforcementVersion != 0 || p.Version != s.request.ExpectedVersion+1 || p.MappingVersion != mapping.Version {
		return false
	}
	return receipt.Validate() == nil && receipt.Outcome == identity.CommitOutcomeCommitted && receipt.Feature != nil && receipt.Feature.Operation.Owner == "sso" && b.OperationID == providerUpdateOperation && b.ActorKind == authorization.SubjectUser && b.TenantID == s.browser.TenantID && b.UserID == s.user && b.ActorID == identity.ActorID(s.user) && b.RecordID == p.ID && receipt.Feature.BeforeVersion == s.request.ExpectedVersion && receipt.Feature.AfterVersion == p.Version
}

type providerUpdateResponse struct {
	ProviderID     string              `json:"providerID"`
	Version        uint64              `json:"version"`
	MappingVersion uint64              `json:"mappingVersion"`
	Completion     directoryCompletion `json:"completion"`
}
