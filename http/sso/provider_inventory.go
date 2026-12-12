package ssohttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"time"
	"unicode/utf8"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const (
	providerInventoryGet  = "identity.sso.provider.get"
	providerInventoryList = "identity.sso.provider.list"
	// PUBLIC_CONTRACTS bounds pages to 100 providers, each with at most 128
	// canonical 253-byte domains. This covers that full projection, not padding.
	providerInventoryMaximumResponse = 4 << 20
)

// ProviderInventoryBrowser preserves original mapped browser custody. It is
// not authentication or org:sso-read authority; the native owner checks both.
type ProviderInventoryBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
}

func (ProviderInventoryBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderInventoryBrowser(redacted)"))
}
func (ProviderInventoryBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderInventoryBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderInventoryListRequest retains the exact bounded public selectors.
// OrganizationID only corroborates the configured native organization; it
// must never replace it. Cursor is opaque and grants no organization authority.
type ProviderInventoryListRequest struct {
	OrganizationID string
	Cursor         sso.ProviderID
	Limit          uint32
}

// ProviderInventoryOwner authenticates the original cookie on every call and
// invokes current native org:sso-read checks in its fixed trusted organization.
// Implementations must reject any selector outside that scope, honor ctx and
// support concurrent calls. Transport session/rate checks do not replace native
// authorization. Returned values are detached safe metadata, never credentials.
type ProviderInventoryOwner interface {
	GetProvider(context.Context, ProviderInventoryBrowser, sso.ProviderID) (sso.ProviderGetResult, error)
	ListProviders(context.Context, ProviderInventoryBrowser, ProviderInventoryListRequest) (sso.ProviderListResult, error)
}

// ProviderInventoryConfig opts into only provider Get/List browser reads.
// Sessions must use current primary authority and SafeRate must share the
// canonical safe-read counters. TrustedOrganizationID must equal the selected
// native owner's organization; request input cannot override either. Borrowed
// owners and clock must remain alive and concurrency-safe for the handler's
// lifetime. No CSRF token, bearer fallback or Idempotency-Key is accepted.
type ProviderInventoryConfig struct {
	Network               identityhttp.NetworkConfig
	Cookie                session.CookiePolicy
	Sessions              *session.SessionService
	SafeRate              *identityhttp.SafeRateLimiter
	Owner                 ProviderInventoryOwner
	TrustedOrganizationID string
	Now                   func() time.Time
	MaximumDuration       time.Duration
}

type providerInventoryHTTP struct {
	config  ProviderInventoryConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	cookie  string
}

type providerInventoryState struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderInventoryBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	provider   sso.ProviderID
	list       ProviderInventoryListRequest
}

// NewProviderInventoryFeature constructs canonical opt-in Get/List operations
// and their closed OpenAPI wire. Construction performs no native work or IO.
// The feature owns no resources; dependencies remain caller-owned.
func NewProviderInventoryFeature(c ProviderInventoryConfig) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if !c.Sessions.Configured() || !c.SafeRate.Configured() || !configuredOwner(c.Owner) || !validProviderID(c.TrustedOrganizationID) || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || len(c.Network.TenantHosts) == 0 {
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
	h := providerInventoryHTTP{config: c, network: network, decoder: decoder, cookie: cookie.Name}
	ops := make([]identityhttp.OperationDescriptor, 0, 2)
	for _, op := range []string{providerInventoryGet, providerInventoryList} {
		handler, err := h.pipeline(op)
		if err != nil {
			return invalid()
		}
		descriptor, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: op, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: providerInventoryMaximumResponse})
		if err != nil {
			return invalid()
		}
		descriptor.Wire = providerInventoryWire(op, cookie.Name)
		ops = append(ops, descriptor)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: ops})
}

func (h providerInventoryHTTP) pipeline(op string) (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerInventoryState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError,
		Decode: func(r *http.Request) (providerInventoryState, error) { return h.decode(r, op) },
		Authenticate: func(r *http.Request, s providerInventoryState) (providerInventoryState, error) {
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			binding, err := read.Session.Bindings()
			if err != nil || binding.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, binding.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s providerInventoryState) error {
			result, err := h.config.SafeRate.Admit(r.Context(), s.facts, op, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return discoveryRateDenial{retry: result.RetryAfter}
			}
			if err != nil || !result.Allowed || s.read.ValidateAt(h.config.Now()) != nil {
				return sso.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s providerInventoryState) { h.execute(w, r, op, s) },
	})
}

func (h providerInventoryHTTP) decode(r *http.Request, op string) (providerInventoryState, error) {
	var s providerInventoryState
	path := "/v1/sso/provider/get"
	if op == providerInventoryList {
		path = "/v1/sso/provider/list"
	}
	if r.URL == nil || r.Method != http.MethodGet || r.URL.Path != path || r.URL.EscapedPath() != path || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody {
		return s, identityhttp.ErrInvalidInput
	}
	for _, name := range []string{"X-CSRF-Token", "Trailer", "Content-Type", "Transfer-Encoding"} {
		if headerPresent(r.Header, name) {
			return s, identityhttp.ErrInvalidInput
		}
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !discoveryHeadersAllowed(r, facts) {
		return s, sso.ErrForbidden
	}
	if _, _, err = h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if _, _, err = h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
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
	s.browser = ProviderInventoryBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	query, err := h.decoder.Query(r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if op == providerInventoryGet {
		if len(query) != 1 || !validProviderID(query.Get("providerID")) {
			return s, identityhttp.ErrInvalidInput
		}
		s.provider = sso.ProviderID(query.Get("providerID"))
		return s, nil
	}
	if len(query) < 2 || len(query) > 3 || !validProviderID(query.Get("organizationID")) {
		return s, identityhttp.ErrInvalidInput
	}
	for name := range query {
		if name != "organizationID" && name != "cursor" && name != "limit" {
			return s, identityhttp.ErrInvalidInput
		}
	}
	limit, err := strconv.ParseUint(query.Get("limit"), 10, 32)
	if err != nil || limit < 1 || limit > 100 || !providerInventoryCursor(query.Get("cursor")) {
		return s, identityhttp.ErrInvalidInput
	}
	if query.Get("organizationID") != h.config.TrustedOrganizationID {
		return s, sso.ErrForbidden
	}
	s.list = ProviderInventoryListRequest{OrganizationID: query.Get("organizationID"), Cursor: sso.ProviderID(query.Get("cursor")), Limit: uint32(limit)}
	return s, nil
}

func providerInventoryCursor(cursor string) bool {
	// PUBLIC_CONTRACTS defines opaque cursors up to 512 bytes. Do not silently
	// reduce this to the current native provider ID pagination profile's bound.
	return len(cursor) <= 512 && utf8.ValidString(cursor)
}

func (h providerInventoryHTTP) execute(w http.ResponseWriter, r *http.Request, op string, s providerInventoryState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	if op == providerInventoryGet {
		result, err := h.config.Owner.GetProvider(r.Context(), s.browser, s.provider)
		if err != nil {
			writeSigninError(w, r, err)
			return
		}
		provider, ok := providerInventoryProjection(result.Provider, h.config.TrustedOrganizationID)
		if !ok || result.Provider.ID != string(s.provider) || r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
			writeSigninError(w, r, sso.ErrUnavailable)
			return
		}
		writeDiscoveryJSON(w, http.StatusOK, struct {
			Provider providerInventoryProvider `json:"provider"`
		}{provider})
		return
	}
	result, err := h.config.Owner.ListProviders(r.Context(), s.browser, s.list)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if len(result.Providers) > int(s.list.Limit) || !providerInventoryCursor(string(result.NextCursor)) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	page := make([]providerInventoryProvider, 0, len(result.Providers))
	seen := make(map[string]bool, len(result.Providers))
	for _, value := range result.Providers {
		provider, ok := providerInventoryProjection(value, h.config.TrustedOrganizationID)
		if !ok || seen[value.ID] {
			writeSigninError(w, r, sso.ErrUnavailable)
			return
		}
		seen[value.ID] = true
		page = append(page, provider)
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, struct {
		Page       []providerInventoryProvider `json:"page"`
		NextCursor string                      `json:"nextCursor,omitempty"`
	}{page, string(result.NextCursor)})
}

type providerInventoryProvider struct {
	ID                 string   `json:"id"`
	OrganizationID     string   `json:"organizationID"`
	Protocol           string   `json:"protocol"`
	Version            uint64   `json:"version"`
	Enabled            bool     `json:"enabled"`
	VerifiedDomains    []string `json:"verifiedDomains"`
	MappingVersion     uint64   `json:"mappingVersion"`
	EnforcementVersion uint64   `json:"enforcementVersion"`
}

func providerInventoryProjection(p sso.Provider, organizationID string) (providerInventoryProvider, bool) {
	if !validProviderID(p.ID) || p.OrganizationID != organizationID || p.Version == 0 || p.MappingVersion == 0 || p.EnforcementVersion == 0 || len(p.VerifiedDomains) > 128 {
		return providerInventoryProvider{}, false
	}
	if p.Protocol != "oidc" && p.Protocol != "oauth2" && p.Protocol != "saml" {
		return providerInventoryProvider{}, false
	}
	domains := make([]string, 0, len(p.VerifiedDomains))
	seen := make(map[string]bool, len(p.VerifiedDomains))
	for _, domain := range p.VerifiedDomains {
		canonical, err := organization.CanonicalDomain(domain)
		if err != nil || canonical != domain || seen[domain] {
			return providerInventoryProvider{}, false
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	return providerInventoryProvider{
		ID: p.ID, OrganizationID: p.OrganizationID, Protocol: p.Protocol,
		Version: p.Version, Enabled: p.Enabled, VerifiedDomains: domains,
		MappingVersion: p.MappingVersion, EnforcementVersion: p.EnforcementVersion,
	}, true
}
