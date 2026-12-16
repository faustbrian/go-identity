package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
	providerEnableOperation = "identity.sso.provider.enable"
	providerEnablePath      = "/v1/sso/provider/enable"
	// Canonical HTTP synchronizers retain the original session-issuance bound,
	// independently of the native owner's shorter current-authority lease.
	providerEnableCSRFMaximumAge = 24 * time.Hour
)

// ProviderEnableBrowser preserves original mapped cookie and CSRF custody,
// not authentication, readiness or fresh org:sso-write authority.
type ProviderEnableBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (ProviderEnableBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderEnableBrowser(redacted)"))
}
func (ProviderEnableBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderEnableBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderEnableRequest selects one disabled provider version and exact
// canonical domain. Preserve all fields and Key across retries. The native
// owner resolves and retains the original domain and credential checkpoints;
// browser input cannot supply checkpoints, organization or command identity.
type ProviderEnableRequest struct {
	ProviderID      string
	ExpectedVersion uint64
	Domain          string
	Key             identity.IdempotencyKey
}

func (ProviderEnableRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderEnableRequest(redacted)"))
}
func (ProviderEnableRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderEnableRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderEnableOwner authenticates the original cookie and separate CSRF
// synchronizer in its fixed trusted tenant/organization. It invokes native
// enablement for its selected static OIDC, OAuth2 or SAML profile with current
// org:sso-write, primary session authority and real organization-owned readiness
// checkpoints. Original checkpoints and stable keyed identity must be retained
// by the existing native preparation,
// never refreshed on retries. The protected write/recovery and disclosure
// boundaries must retain native current-authority and readiness checks.
// Calls must honor ctx and support concurrency. Transport checks confer no
// native authority, readiness, commit identity or checkpoint ownership.
type ProviderEnableOwner interface {
	EnableProvider(context.Context, ProviderEnableBrowser, ProviderEnableRequest) (sso.ProviderEnableResult, error)
}

// ProviderEnableAdminRate enters the shared canonical rate.admin counters with
// the current primary session user, not a caller-selected actor. It must fail
// closed when unavailable. Retry-After is meaningful only with ErrRateLimited.
type ProviderEnableAdminRate interface {
	Configured() bool
	AdmitProviderEnable(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderEnableConfig opts into one static OIDC, OAuth2 or SAML browser profile.
// Sessions must read current primary authority. TrustedOrganizationID must equal
// the native owner's fixed organization and cannot be overridden by request input.
// TrustedProtocol must equal the native owner's fixed protocol: exactly "oidc",
// "oauth2" or "saml". Empty retains the original OIDC profile. Neither selector grants
// readiness or authority; both corroborate the native committed result.
// The native NewProviderEnableSAMLBrowserService requires locally validated
// static configuration, an installed signing bundle and the disable owner;
// selecting SAML here cannot turn registration alone into readiness.
// Origins are exact mapped HTTPS origins; bearer and Referer fallbacks are
// forbidden. Dependencies remain caller-owned, live and concurrency-safe for
// the handler's lifetime. Construction performs no provider IO or native work.
type ProviderEnableConfig struct {
	Network               identityhttp.NetworkConfig
	TrustedOrigins        []identityhttp.Origin
	Cookie                session.CookiePolicy
	Sessions              *session.SessionService
	AdminRate             ProviderEnableAdminRate
	Owner                 ProviderEnableOwner
	TrustedOrganizationID string
	TrustedProtocol       string
	Now                   func() time.Time
	MaximumDuration       time.Duration
}

type providerEnableHTTP struct {
	config  ProviderEnableConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

type providerEnableHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderEnableBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    ProviderEnableRequest
}

// NewProviderEnableFeature selects only POST /v1/sso/provider/enable and its
// closed keyed browser wire. It adds no registration, discovery, credentials,
// disablement, enforcement or sign-in operation.
func NewProviderEnableFeature(c ProviderEnableConfig) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if c.TrustedProtocol == "" {
		c.TrustedProtocol = "oidc"
	}
	if c.TrustedProtocol != "oidc" && c.TrustedProtocol != "oauth2" && c.TrustedProtocol != "saml" {
		return invalid()
	}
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
	h := providerEnableHTTP{c, network, decoder, csrf, cookie.Name}
	handler, err := h.pipeline()
	if err != nil {
		return invalid()
	}
	// #nosec G101 -- CSRF header name and policy, not a credential.
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: providerEnableOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: providerEnableCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		return invalid()
	}
	op.Wire = providerEnableWire(cookie.Name, c.TrustedProtocol)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}

func (h providerEnableHTTP) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerEnableHTTPState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s providerEnableHTTPState) (providerEnableHTTPState, error) {
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(providerEnableCSRFMaximumAge)) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s providerEnableHTTPState) error {
			retry, err := h.config.AdminRate.AdmitProviderEnable(r.Context(), s.facts, providerEnableOperation, s.user)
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

func (h providerEnableHTTP) decode(r *http.Request) (providerEnableHTTPState, error) {
	var s providerEnableHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != providerEnablePath || r.URL.EscapedPath() != providerEnablePath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 {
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
	s.browser = ProviderEnableBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.request, err = providerEnableDecode(body, key)
	return s, err
}

func providerEnableDecode(body map[string]json.RawMessage, key identity.IdempotencyKey) (ProviderEnableRequest, error) {
	var request ProviderEnableRequest
	invalid := func() (ProviderEnableRequest, error) { return ProviderEnableRequest{}, identityhttp.ErrInvalidInput }
	if len(body) != 3 || json.Unmarshal(body["providerID"], &request.ProviderID) != nil || !directoryProviderID(sso.ProviderID(request.ProviderID)) || json.Unmarshal(body["expectedVersion"], &request.ExpectedVersion) != nil || request.ExpectedVersion == 0 || request.ExpectedVersion == math.MaxUint64 || json.Unmarshal(body["domain"], &request.Domain) != nil || key == (identity.IdempotencyKey{}) {
		return invalid()
	}
	canonical, err := organization.CanonicalDomain(request.Domain)
	if err != nil || canonical != request.Domain {
		return invalid()
	}
	request.Key = key
	return request, nil
}

func (h providerEnableHTTP) execute(w http.ResponseWriter, r *http.Request, s providerEnableHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.config.Owner.EnableProvider(r.Context(), s.browser, s.request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !providerEnableResultValid(s, out, h.config.TrustedOrganizationID, h.config.TrustedProtocol) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, providerEnableResponse{out.Provider.ID, out.Provider.Version, out.Provider.Enabled, directoryCompletion{out.Completion.Binding.CommandID, "committed"}})
}

func providerEnableResultValid(s providerEnableHTTPState, out sso.ProviderEnableResult, organizationID, protocol string) bool {
	p, receipt := out.Provider, out.Completion
	if p.ID != s.request.ProviderID || p.OrganizationID != organizationID || p.Protocol != protocol || !p.Enabled || p.Version != s.request.ExpectedVersion+1 || p.MappingVersion == 0 || len(p.VerifiedDomains) == 0 || len(p.VerifiedDomains) > 128 {
		return false
	}
	selected := false
	seen := make(map[string]bool, len(p.VerifiedDomains))
	for _, domain := range p.VerifiedDomains {
		canonical, err := organization.CanonicalDomain(domain)
		if err != nil || canonical != domain || seen[domain] {
			return false
		}
		seen[domain] = true
		if domain == s.request.Domain {
			selected = true
		}
	}
	if !selected || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return false
	}
	b, feature := receipt.Binding, receipt.Feature
	return feature.Operation.Owner == "sso" && b.OperationID == providerEnableOperation && b.ActorKind == authorization.SubjectUser && b.TenantID == s.browser.TenantID && b.UserID == s.user && b.ActorID == identity.ActorID(s.user) && b.RecordID == p.ID && feature.BeforeVersion == s.request.ExpectedVersion && feature.AfterVersion == p.Version
}

type providerEnableResponse struct {
	ProviderID string              `json:"providerID"`
	Version    uint64              `json:"version"`
	Enabled    bool                `json:"enabled"`
	Completion directoryCompletion `json:"completion"`
}
