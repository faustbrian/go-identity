package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const (
	breakGlassConsumeOperation  = "identity.sso.break-glass.consume"
	breakGlassConsumePath       = "/v1/sso/break-glass/consume"
	breakGlassConsumeFlowCookie = "__Host-identity_sso_recovery_flow"
	breakGlassConsumeCookie     = "__Host-identity_sso_recovery"
	breakGlassConsumeCSRFCookie = "__Host-identity_sso_recovery_csrf"
	// The native BreakGlassConsumeService caps recovery at five minutes and at
	// the original capability and scoped flow expiries, whichever ends first.
	breakGlassConsumeMaximumLifetime = 5 * time.Minute
)

// BreakGlassConsumeRequest borrows an original capability and exact isolated
// browser proof for one fixed enforcement-disable recovery. TenantID and Origin
// come from trusted HTTPS resolution; the other fields corroborate native scope.
// No field selects an actor, command ID, ordinary session, audience or lifetime.
// Observe must not transfer Proof, and no owner may retain the request.
type BreakGlassConsumeRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	PolicyVersion  uint64
	Origin         string
	Proof          capability.Proof
	PreAuthID      identity.PreAuthTransactionID
	Cookie         session.Token
}

// BreakGlassConsumeObservation contains only authenticated original attribution
// and the earlier original flow/grant expiry. It confers no redemption authority.
// Recipient must come from the verified grant and matching original scoped flow,
// never a client selector. No credential, command or effect may be prepared here.
type BreakGlassConsumeObservation struct {
	Recipient identity.UserID
	ExpiresAt time.Time
}

// BreakGlassConsumeResult represents only a fresh confirmed native redemption.
// Reveal lends the original recovery-only token and synchronizer together once,
// synchronously and within ctx and the original owner/operation lifetime. Copies
// share the native disclosure claim. Errors, replay and unknown completion must
// not carry Reveal or a newly generated retry identifier. ExpiresAt is the
// original authoritative expiry, never reconstructed or extended by transport.
type BreakGlassConsumeResult struct {
	RecoverySessionID identity.CommandID
	AuditID           string
	ExpiresAt         time.Time
	Reveal            func(context.Context, func(context.Context, session.Token, session.CSRFToken) error) error
}

// BreakGlassConsumeOwner is the trusted native grant/scoped-browser owner.
// Observe authenticates without effects and preserves Proof for Consume.
// Consume repeats every current native check and atomically burns the original
// grant and flow with the restricted recovery session and distinct use audit.
// The owner, not HTTP, retains original server command and recovery custody;
// unknown outcomes never authorize redispatch under a new command. Calls must
// honor ctx, support concurrency and never mint an ordinary authentication session.
type BreakGlassConsumeOwner interface {
	ObserveBreakGlassConsume(context.Context, BreakGlassConsumeRequest) (BreakGlassConsumeObservation, error)
	ConsumeBreakGlass(context.Context, BreakGlassConsumeRequest) (BreakGlassConsumeResult, error)
}

// BreakGlassConsumeAdminRate enters the existing atomic shared rate.admin
// actor/tenant/full-IP budgets using only the verified original recipient.
// It grants no organization-owner authority. No process-local or IP-only
// replacement is permitted; unavailable or ambiguous admission fails closed.
// RetryAfter is meaningful only with ErrRateLimited.
type BreakGlassConsumeAdminRate interface {
	Configured() bool
	AdmitBreakGlassConsume(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// BreakGlassConsumeConfig explicitly selects a raw handler for one mapped HTTPS
// tenant and exact Origin. Cookie and CSRFCookie must select the dedicated strict
// recovery-only names. Dependencies are borrowed, concurrency-safe and must
// outlive the handler; construction performs no IO or implicit browser bootstrap.
type BreakGlassConsumeConfig struct {
	Network         identityhttp.NetworkConfig
	TenantID        identity.TenantID
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	CSRFCookie      session.CSRFCookiePolicy
	AdminRate       BreakGlassConsumeAdminRate
	Owner           BreakGlassConsumeOwner
	Now             func() time.Time
	MaximumDuration time.Duration
}

type breakGlassConsumeHTTP struct {
	config       BreakGlassConsumeConfig
	network      *identityhttp.NetworkResolver
	origin       *identityhttp.OriginGuard
	decoder      *identityhttp.RequestDecoder
	remember     session.RememberPolicy
	flowDeletion http.Cookie
}
type breakGlassConsumeState struct {
	facts       identityhttp.NetworkFacts
	request     BreakGlassConsumeRequest
	observation BreakGlassConsumeObservation
}
type breakGlassConsumeCustody struct{ proof capability.Proof }
type breakGlassConsumeCustodyKey struct{}
type breakGlassConsumeHandler struct{ pipeline http.Handler }

// NewBreakGlassConsumeHandler builds only POST /v1/sso/break-glass/consume.
// It does not mount a route, bootstrap a flow, expose policy mutation or select
// ordinary authentication. Only native-confirmed fresh redemption may deliver
// recovery credentials; all denied and unknown replies are credential-free.
func NewBreakGlassConsumeHandler(c BreakGlassConsumeConfig) (http.Handler, error) {
	if !directoryProviderID(sso.ProviderID(c.TenantID)) || !configuredOwner(c.Owner) || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	auth, err := c.Cookie.DeletionAttributes()
	csrf, csrfErr := c.CSRFCookie.DeletionAttributes()
	if err != nil || csrfErr != nil || auth.Name != breakGlassConsumeCookie || csrf.Name != breakGlassConsumeCSRFCookie || auth.SameSite != http.SameSiteStrictMode || csrf.SameSite != http.SameSiteStrictMode {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	limits := c.Network.Limits
	// Capability text is at most 4096 bytes; scalar selectors need at most
	// 128 bytes each. Bound the raw envelope and fully decoded data separately.
	limits.MaximumBodyBytes = min(limits.MaximumBodyBytes, 8192)
	limits.MaximumDecodedBytes = min(limits.MaximumDecodedBytes, 8192)
	limits.MaximumFields = min(limits.MaximumFields, 8)
	limits.MaximumDepth = min(limits.MaximumDepth, 2)
	decoder, err := identityhttp.NewRequestDecoder(limits)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	flow, _ := session.NewCookiePolicy(session.CookieConfig{Name: breakGlassConsumeFlowCookie, SameSite: http.SameSiteStrictMode})
	deletion, _ := flow.DeletionAttributes()
	// Cookie.Attributes accepts authoritative remaining lifetimes below the
	// ordinary issuance-policy minimum. Its persistent profile rounds down
	// without ever extending the native recovery-only expiry.
	remember, err := session.ResolveRememberPolicy(session.PersistentSession, session.LifetimeConfig{Default: session.PersistentSession, AbsoluteTTL: 15 * time.Minute, IdleTTL: 5 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h := breakGlassConsumeHTTP{c, network, origin, decoder, remember, deletion}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[breakGlassConsumeState]{MaximumDuration: c.MaximumDuration, Decode: h.decode, Authenticate: h.observe, Admit: h.admit, Handle: h.execute, Reject: rejectBreakGlassConsume})
	if err != nil {
		return nil, err
	}
	return &breakGlassConsumeHandler{pipeline}, nil
}

func (h *breakGlassConsumeHandler) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	pipeline, err := identityhttp.WithOperationMiddleware(h.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &breakGlassConsumeHandler{pipeline}, nil
}
func (h *breakGlassConsumeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		rejectBreakGlassConsume(w, r, identityhttp.ErrInvalidInput)
		return
	}
	custody := &breakGlassConsumeCustody{}
	// ParseProof owns mutable secret bytes. Destroy them even when a later
	// stage denies or its request context has already expired.
	defer func() {
		_ = custody.proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	}()
	h.pipeline.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), breakGlassConsumeCustodyKey{}, custody)))
}

func (h breakGlassConsumeHTTP) decode(r *http.Request) (s breakGlassConsumeState, err error) {
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != breakGlassConsumePath || r.URL.EscapedPath() != breakGlassConsumePath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 || headerPresent(r.Header, "X-CSRF-Token") {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = h.network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.TenantID() != h.config.TenantID || s.facts.Scheme() != "https" || s.facts.Origin() != string(h.config.Origin) || !discoveryHeadersAllowed(r, s.facts) {
		return s, sso.ErrForbidden
	}
	if _, err = h.origin.CheckBound(r, h.config.Origin); err != nil {
		return s, sso.ErrForbidden
	}
	if _, _, err = h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if _, _, err = h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	bearer, _, err := h.decoder.CookieBearer(r, breakGlassConsumeFlowCookie, identityhttp.HeaderRequired)
	if err != nil {
		return s, sso.ErrForbidden
	}
	cookie, err := session.ParseToken(bearer.Token())
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	s.request, err = breakGlassConsumeDecode(body)
	if err != nil {
		return s, err
	}
	r.Context().Value(breakGlassConsumeCustodyKey{}).(*breakGlassConsumeCustody).proof = s.request.Proof
	s.request.TenantID, s.request.Origin, s.request.Cookie = s.facts.TenantID(), s.facts.Origin(), cookie
	return s, nil
}

func breakGlassConsumeDecode(body map[string]json.RawMessage) (BreakGlassConsumeRequest, error) {
	invalid := func() (BreakGlassConsumeRequest, error) {
		return BreakGlassConsumeRequest{}, identityhttp.ErrInvalidInput
	}
	if len(body) != 4 {
		return invalid()
	}
	var org, proof, flow string
	var version uint64
	if !providerUpdateString(body, "organizationID", &org, true) || !directoryProviderID(sso.ProviderID(org)) || json.Unmarshal(body["policyVersion"], &version) != nil || version == 0 || version == math.MaxUint64 || !providerUpdateString(body, "preAuthID", &flow, true) || !providerUpdateString(body, "capability", &proof, true) || len(proof) > 4096 {
		return invalid()
	}
	id, err := identity.ParsePreAuthTransactionID(flow)
	if err != nil {
		return invalid()
	}
	limits := capability.DefaultLimits()
	limits.MaxTokenBytes = min(limits.MaxTokenBytes, 4096)
	typed, err := capability.ParseProof(proof, limits)
	if err != nil {
		return invalid()
	}
	return BreakGlassConsumeRequest{OrganizationID: organization.ID(org), PolicyVersion: version, PreAuthID: id, Proof: typed}, nil
}

func (h breakGlassConsumeHTTP) observe(r *http.Request, s breakGlassConsumeState) (breakGlassConsumeState, error) {
	observation, err := h.config.Owner.ObserveBreakGlassConsume(r.Context(), s.request)
	if err != nil {
		return s, err
	}
	if r.Context().Err() != nil || !directoryProviderID(sso.ProviderID(observation.Recipient)) || !breakGlassConsumeExpiry(h.config.Now(), observation.ExpiresAt) {
		return s, sso.ErrUnavailable
	}
	s.observation = observation
	return s, nil
}
func (h breakGlassConsumeHTTP) admit(r *http.Request, s breakGlassConsumeState) error {
	if !breakGlassConsumeExpiry(h.config.Now(), s.observation.ExpiresAt) {
		return sso.ErrUnavailable
	}
	retry, err := h.config.AdminRate.AdmitBreakGlassConsume(r.Context(), s.facts, breakGlassConsumeOperation, s.observation.Recipient)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return discoveryRateDenial{retry}
	}
	if err != nil || !breakGlassConsumeExpiry(h.config.Now(), s.observation.ExpiresAt) {
		return sso.ErrUnavailable
	}
	return nil
}

func (h breakGlassConsumeHTTP) execute(w http.ResponseWriter, r *http.Request, s breakGlassConsumeState) {
	current := func() bool {
		return r.Context().Err() == nil && breakGlassConsumeExpiry(h.config.Now(), s.observation.ExpiresAt)
	}
	if !current() {
		rejectBreakGlassConsume(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.config.Owner.ConsumeBreakGlass(r.Context(), s.request)
	if err != nil {
		rejectBreakGlassConsume(w, r, err)
		return
	}
	_, idErr := identity.ParseCommandID(string(out.RecoverySessionID))
	if !current() || idErr != nil || !directoryProviderID(sso.ProviderID(out.AuditID)) || out.Reveal == nil || !breakGlassConsumeExpiry(h.config.Now(), out.ExpiresAt) || out.ExpiresAt.After(s.observation.ExpiresAt) {
		rejectBreakGlassConsume(w, r, sso.ErrUnavailable)
		return
	}
	metadata := breakGlassConsumeResponse{out.RecoverySessionID, out.AuditID, out.ExpiresAt, "committed"}
	var authValue, csrfValue string
	calls := 0
	var callbackErr error
	err = out.Reveal(r.Context(), func(ctx context.Context, token session.Token, synchronizer session.CSRFToken) error {
		calls++
		if calls != 1 || ctx == nil || ctx.Err() != nil || !current() || !breakGlassConsumeExpiry(h.config.Now(), out.ExpiresAt) {
			callbackErr = sso.ErrUnavailable
			return callbackErr
		}
		authValue, callbackErr = token.Reveal()
		if callbackErr == nil {
			csrfValue, callbackErr = synchronizer.Reveal()
		}
		if callbackErr != nil || authValue == "" || csrfValue == "" {
			callbackErr = sso.ErrUnavailable
		}
		return callbackErr
	})
	// Max-Age is relative to delivery, not native callback entry. Stage only
	// owned credential output above, then calculate both cookies together from
	// final server time and the unchanged original native expiry. That expiry
	// was already required to be no later than the original flow/grant cutoff.
	deliveryNow := h.config.Now()
	if err != nil || callbackErr != nil || calls != 1 || r.Context().Err() != nil || !breakGlassConsumeExpiry(deliveryNow, s.observation.ExpiresAt) || !breakGlassConsumeExpiry(deliveryNow, out.ExpiresAt) {
		rejectBreakGlassConsume(w, r, sso.ErrUnavailable)
		return
	}
	// #nosec G124 -- session.CookiePolicy sets Secure, HttpOnly and SameSite; only the session-bound synchronizer CSRF cookie is readable, by design.
	auth, csrf, err := h.deliveryCookies(deliveryNow, out.ExpiresAt)
	if err != nil {
		rejectBreakGlassConsume(w, r, sso.ErrUnavailable)
		return
	}
	auth.Value, csrf.Value = authValue, csrfValue
	if auth.Valid() != nil || csrf.Valid() != nil || r.Context().Err() != nil {
		rejectBreakGlassConsume(w, r, sso.ErrUnavailable)
		return
	}
	clearSigninHeaders(w)
	w.Header().Del("Content-Length")
	w.Header().Del("Retry-After")
	w.Header().Add("Set-Cookie", auth.String())
	w.Header().Add("Set-Cookie", csrf.String())
	w.Header().Add("Set-Cookie", h.flowDeletion.String())
	writeDiscoveryJSON(w, http.StatusOK, metadata)
}

func (h breakGlassConsumeHTTP) deliveryCookies(now, expiry time.Time) (http.Cookie, http.Cookie, error) {
	auth, err := h.config.Cookie.Attributes(h.remember, now, expiry)
	if err != nil {
		return http.Cookie{}, http.Cookie{}, err
	}
	csrf, err := h.config.CSRFCookie.Attributes(h.remember, now, expiry)
	return auth, csrf, err
}

// breakGlassConsumeExpiry checks years in UTC: the recovery cookies carry the
// expiry as a UTC HTTP date, which has no five-digit or negative year.
func breakGlassConsumeExpiry(now, expiry time.Time) bool {
	u, e := now.UTC(), expiry.UTC()
	return !now.IsZero() && u.Year() >= 1 && u.Year() <= 9999 && !expiry.IsZero() && e.Year() >= 1 && e.Year() <= 9999 && expiry.Sub(now) >= time.Second && !expiry.After(now.Add(breakGlassConsumeMaximumLifetime))
}
func rejectBreakGlassConsume(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Del("Content-Length")
	w.Header().Del("Retry-After")
	writeSigninError(w, r, err)
}

type breakGlassConsumeResponse struct {
	RecoverySessionID identity.CommandID `json:"recoverySessionID"`
	AuditID           string             `json:"auditID"`
	ExpiresAt         time.Time          `json:"expiresAt"`
	CommitOutcome     string             `json:"commitOutcome"`
}

func (BreakGlassConsumeRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.BreakGlassConsumeRequest(redacted)"))
}
func (BreakGlassConsumeRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.BreakGlassConsumeResult(redacted)"))
}
func (BreakGlassConsumeResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.BreakGlassConsumeConfig(redacted)"))
}
func (BreakGlassConsumeConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (breakGlassConsumeState) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.breakGlassConsumeState(redacted)"))
}
func (breakGlassConsumeState) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (breakGlassConsumeState) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
