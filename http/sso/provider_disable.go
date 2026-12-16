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
	"github.com/faustbrian/go-sso"
)

const (
	providerDisableOperation = "identity.sso.provider.disable"
	providerDisablePath      = "/v1/sso/provider/disable"
	// Canonical HTTP synchronizers retain the original session-issuance bound;
	// this is separate from the native owner's shorter current-authority lease.
	providerDisableCSRFMaximumAge = 24 * time.Hour
)

// ProviderDisableBrowser carries original cookie and CSRF custody from a
// mapped HTTPS tenant. It is not a principal or org:sso-write proof.
type ProviderDisableBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (ProviderDisableBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderDisableBrowser(redacted)"))
}
func (ProviderDisableBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderDisableBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderDisableOwner authenticates the original cookie and synchronizer and
// retains the trusted organization and protocol binding. It must invoke the
// native disable operation with fresh org:sso-write authorization, current
// session custody, expected provider version and exact drain/revoke policy
// checked at the protected write/recovery boundary and before disclosure.
// Matching repeats recover native identity; no caller command or key is used.
// Calls must honor ctx and support concurrent requests. Transport admission
// never replaces native authorization, CSRF HMAC or lifecycle checks.
type ProviderDisableOwner interface {
	DisableProvider(context.Context, ProviderDisableBrowser, sso.ProviderDisableRequest) (sso.ProviderDisableResult, error)
}

// ProviderDisableAdminRate enters the shared canonical rate.admin budget using
// the current primary session's user, never a caller-selected actor. It must
// share counters with other administrative operations and fail closed when
// unavailable. Retry-After is meaningful only with ErrRateLimited.
type ProviderDisableAdminRate interface {
	Configured() bool
	AdmitProviderDisable(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderDisableConfig opts into only the canonical browser disable operation.
// Sessions must read current primary authority, not a cached positive model.
// Origins are exact mapped HTTPS origins; bearer and Referer fallbacks are
// forbidden. Borrowed dependencies must outlive the handler and be safe for
// concurrent calls. No provider network operation occurs during construction.
type ProviderDisableConfig struct {
	Network         identityhttp.NetworkConfig
	TrustedOrigins  []identityhttp.Origin
	Cookie          session.CookiePolicy
	Sessions        *session.SessionService
	AdminRate       ProviderDisableAdminRate
	Owner           ProviderDisableOwner
	Now             func() time.Time
	MaximumDuration time.Duration
}

type providerDisableHTTP struct {
	config  ProviderDisableConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

type providerDisableHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderDisableBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    sso.ProviderDisableRequest
}

// NewProviderDisableFeature selects only POST /v1/sso/provider/disable and its
// closed OpenAPI wire. Repeat the original provider, version, reason and
// drain/revoke selection without an Idempotency-Key. It adds no enablement,
// deletion, configuration, credential lifecycle or sign-in route.
func NewProviderDisableFeature(c ProviderDisableConfig) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if !c.Sessions.Configured() || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) {
		return invalid()
	}
	if c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || len(c.Network.TenantHosts) == 0 {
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
	h := providerDisableHTTP{c, network, decoder, csrf, cookie.Name}
	handler, err := h.pipeline()
	if err != nil {
		return invalid()
	}
	// #nosec G101 -- CSRF header name and policy, not a credential.
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: providerDisableOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: providerDisableCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		return invalid()
	}
	op.Wire = providerDisableWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}

func (h providerDisableHTTP) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerDisableHTTPState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s providerDisableHTTPState) (providerDisableHTTPState, error) {
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(providerDisableCSRFMaximumAge)) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s providerDisableHTTPState) error {
			retry, err := h.config.AdminRate.AdmitProviderDisable(r.Context(), s.facts, providerDisableOperation, s.user)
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

func (h providerDisableHTTP) decode(r *http.Request) (providerDisableHTTPState, error) {
	var s providerDisableHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != providerDisablePath || r.URL.EscapedPath() != providerDisablePath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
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
	s.browser = ProviderDisableBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.request, err = providerDisableDecode(body)
	return s, err
}

func providerDisableDecode(body map[string]json.RawMessage) (sso.ProviderDisableRequest, error) {
	var request sso.ProviderDisableRequest
	var mode sso.ActiveTransactionDispositionMode
	invalid := func() (sso.ProviderDisableRequest, error) {
		return sso.ProviderDisableRequest{}, identityhttp.ErrInvalidInput
	}
	if len(body) != 4 || json.Unmarshal(body["providerID"], &request.ProviderID) != nil || json.Unmarshal(body["expectedVersion"], &request.ExpectedVersion) != nil || json.Unmarshal(body["reason"], &request.Reason) != nil || json.Unmarshal(body["activeTransactionDisposition"], &mode) != nil {
		return invalid()
	}
	disposition, err := sso.NewActiveTransactionDisposition(sso.ProviderID(request.ProviderID), request.ExpectedVersion, mode)
	if err != nil {
		return invalid()
	}
	request.ActiveTransactionDisposition = disposition
	if request.Validate() != nil {
		return invalid()
	}
	return request, nil
}

func (h providerDisableHTTP) execute(w http.ResponseWriter, r *http.Request, s providerDisableHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.config.Owner.DisableProvider(r.Context(), s.browser, s.request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !providerDisableResultValid(s, out) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, providerDisableResponse{out.Deleted, out.Disabled, out.ActiveTransactionCount, directoryCompletion{out.Completion.Binding.CommandID, "committed"}})
}

func providerDisableResultValid(s providerDisableHTTPState, out sso.ProviderDisableResult) bool {
	// ProviderDisableResult owns the inclusive one-million reporting ceiling
	// and the exclusive terminal deleted/disabled alternatives. Count zero is
	// valid and never upgraded into evidence that cleanup completed.
	if out.ActiveTransactionCount > 1_000_000 || out.Deleted == out.Disabled {
		return false
	}
	receipt, binding := out.Completion, out.Completion.Binding
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return false
	}
	if receipt.Feature.Operation.Owner != "sso" || binding.OperationID != providerDisableOperation || binding.RecordID != s.request.ProviderID {
		return false
	}
	if binding.ActorKind != authorization.SubjectUser || binding.TenantID != s.browser.TenantID || binding.UserID != s.user || binding.ActorID != identity.ActorID(s.user) {
		return false
	}
	return receipt.Feature.BeforeVersion == s.request.ExpectedVersion && receipt.Feature.AfterVersion == s.request.ExpectedVersion+1
}

type providerDisableResponse struct {
	Deleted                bool                `json:"deleted"`
	Disabled               bool                `json:"disabled"`
	ActiveTransactionCount uint32              `json:"activeTransactionCount"`
	Completion             directoryCompletion `json:"completion"`
}
