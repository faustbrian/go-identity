package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

// The HTTP synchronizer is bound to the original session issuance, independent
// of the native owner's shorter current-authority lease.
const providerRegistrationCSRFMaximumAge = 24 * time.Hour

type providerRegistrationHTTPConfig struct {
	network      identityhttp.NetworkConfig
	origins      []identityhttp.Origin
	cookie       session.CookiePolicy
	sessions     *session.SessionService
	organization string
	now          func() time.Time
	duration     time.Duration
}

type providerRegistrationOperation[T any] struct {
	id, path, protocol string
	decode             func(map[string]json.RawMessage, identity.IdempotencyKey) (T, error)
	register           func(context.Context, ProviderRegisterOIDCBrowser, T) (providerRegistrationResult, error)
	bindings           func(T) ([]string, sso.AttributeMapping)
	admit              func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
	wire               func(string) *identityhttp.WireOperation
	project            func(providerRegistrationResponse) (any, error)
}

type providerRegistrationResult struct {
	Provider                     sso.Provider
	VerificationRequirementCount uint32
	Completion                   sso.Completion
}

type providerRegistrationHTTPState[T any] struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderRegisterOIDCBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    T
}

func newProviderRegistrationFeature[T any](c providerRegistrationHTTPConfig, o providerRegistrationOperation[T]) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if !c.sessions.Configured() || !validProviderID(c.organization) || c.now == nil || c.duration < time.Millisecond || c.duration > 5*time.Second || len(c.network.TenantHosts) == 0 {
		return invalid()
	}
	network, err := identityhttp.NewNetworkResolver(c.network)
	if err != nil {
		return invalid()
	}
	decoder, err := identityhttp.NewRequestDecoder(c.network.Limits)
	if err != nil {
		return invalid()
	}
	cookie, err := c.cookie.DeletionAttributes()
	if err != nil {
		return invalid()
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.origins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return invalid()
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return invalid()
	}
	handler := providerRegistrationHTTP[T]{config: c, operation: o, network: network, decoder: decoder, csrf: csrf, cookie: cookie.Name}
	pipeline, err := handler.pipeline()
	if err != nil {
		return invalid()
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "sso", OperationID: o.id, Handler: pipeline, MaximumSerializedBytes: 4096,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: providerRegistrationCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err != nil {
		return invalid()
	}
	op.Wire = o.wire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}

type providerRegistrationHTTP[T any] struct {
	config    providerRegistrationHTTPConfig
	operation providerRegistrationOperation[T]
	network   *identityhttp.NetworkResolver
	decoder   *identityhttp.RequestDecoder
	csrf      *identityhttp.CSRFDecoder
	cookie    string
}

func (h providerRegistrationHTTP[T]) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerRegistrationHTTPState[T]]{
		MaximumDuration: h.config.duration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: h.authenticate, Admit: h.admit, Handle: h.execute,
	})
}

func (h providerRegistrationHTTP[T]) decode(r *http.Request) (providerRegistrationHTTPState[T], error) {
	var s providerRegistrationHTTPState[T]
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != h.operation.path || r.URL.EscapedPath() != h.operation.path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 {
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
	s.request, err = h.operation.decode(body, key)
	return s, err
}

func (h providerRegistrationHTTP[T]) authenticate(r *http.Request, s providerRegistrationHTTPState[T]) (providerRegistrationHTTPState[T], error) {
	read, err := h.config.sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
	if err != nil {
		return s, sso.ErrUnavailable
	}
	bound, err := read.Session.Bindings()
	if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.now().Before(bound.IssuedAt.Add(providerRegistrationCSRFMaximumAge)) {
		return s, sso.ErrForbidden
	}
	s.read, s.user = read, bound.UserID
	return s, nil
}

func (h providerRegistrationHTTP[T]) admit(r *http.Request, s providerRegistrationHTTPState[T]) error {
	retry, err := h.operation.admit(r.Context(), s.facts, h.operation.id, s.user)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return discoveryRateDenial{retry: retry}
	}
	if err != nil || s.read.ValidateAt(h.config.now()) != nil {
		return sso.ErrUnavailable
	}
	return nil
}

func (h providerRegistrationHTTP[T]) execute(w http.ResponseWriter, r *http.Request, s providerRegistrationHTTPState[T]) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.operation.register(r.Context(), s.browser, s.request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.now()) != nil || !h.resultValid(s, out) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	p := out.Provider
	response := providerRegistrationResponse{p.ID, p.Version, p.Enabled, p.MappingVersion, out.VerificationRequirementCount, directoryCompletion{out.Completion.Binding.CommandID, "committed"}}
	if h.operation.project != nil {
		projection, err := h.operation.project(response)
		if err != nil {
			writeSigninError(w, r, sso.ErrUnavailable)
			return
		}
		writeDiscoveryJSON(w, http.StatusOK, projection)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, response)
}

func (h providerRegistrationHTTP[T]) resultValid(s providerRegistrationHTTPState[T], out providerRegistrationResult) bool {
	p, receipt := out.Provider, out.Completion
	domains, attributes := h.operation.bindings(s.request)
	mapping, err := attributes.Spec()
	if err != nil || !validProviderID(p.ID) || p.OrganizationID != h.config.organization || p.Protocol != h.operation.protocol || p.Enabled || p.Version != 1 || p.MappingVersion != mapping.Version || len(p.VerifiedDomains) != 0 || int64(out.VerificationRequirementCount) != int64(len(domains)) {
		return false
	}
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return false
	}
	b, feature := receipt.Binding, receipt.Feature
	return feature.Operation.Owner == "sso" && b.OperationID == h.operation.id && b.ActorKind == authorization.SubjectUser && b.TenantID == s.browser.TenantID && b.UserID == s.user && b.ActorID == identity.ActorID(s.user) && b.RecordID == p.ID && feature.BeforeVersion == 0 && feature.AfterVersion == 1
}

type providerRegistrationResponse struct {
	ProviderID                   string              `json:"providerID"`
	Version                      uint64              `json:"version"`
	Enabled                      bool                `json:"enabled"`
	MappingVersion               uint64              `json:"mappingVersion"`
	VerificationRequirementCount uint32              `json:"verificationRequirementCount"`
	Completion                   directoryCompletion `json:"completion"`
}
