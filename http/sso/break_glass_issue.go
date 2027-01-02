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
	breakGlassIssueOperation = "identity.sso.break-glass.issue"
	breakGlassIssuePath      = "/v1/sso/break-glass/issue"
	// Like enforcement updates, HTTP synchronizers retain the original
	// session-issuance bound independently of native fresh-factor authority.
	breakGlassIssueCSRFMaximumAge = 24 * time.Hour
)

// BreakGlassIssueBrowser preserves the original cookie and synchronizer from
// an exact trusted HTTPS origin. It grants no principal, factor, permission or
// organization authority; the native owner must authenticate these values.
type BreakGlassIssueBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (BreakGlassIssueBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.BreakGlassIssueBrowser(redacted)"))
}
func (BreakGlassIssueBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (BreakGlassIssueBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// BreakGlassIssueResult borrows an exact original native receipt. Only a fresh
// acknowledged commit may carry ExpiresAt and Reveal together; an exact committed
// retry carries neither, and never reconstructs an original expiry. AuditID is
// optional safe original metadata and must agree with the receipt when present.
// Reveal synchronously invokes its callback once with borrowed native opaque
// text, then clears its borrow. It must honor ctx, preserve original reveal-once
// custody and never retry disclosure. The receiver must not retain the callback
// or invoke it concurrently. A failure grants no success/disclosure authority.
type BreakGlassIssueResult struct {
	Receipt   identity.CommandResult
	AuditID   string
	ExpiresAt time.Time
	Reveal    func(context.Context, func(context.Context, []byte) error) error
}

func (BreakGlassIssueResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.BreakGlassIssueResult(redacted)"))
}
func (BreakGlassIssueResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// BreakGlassIssueOwner invokes the real native keyed issue owner exactly once
// after HTTP current-session and shared-quota admission. It must independently
// require original password/TOTP cookie and stored CSRF custody, exact fresh
// organization-owner plus org:sso-break-glass authority, current named recipient
// and policy revision, and native atomic audit/capability effects. The native
// owner alone owns command identity, the fixed fifteen-minute grant, recovery
// and final authority rechecks. Matching retries never prepare or decrypt a new
// credential. Calls must honor ctx and support concurrent independent requests.
type BreakGlassIssueOwner interface {
	IssueBreakGlass(context.Context, BreakGlassIssueBrowser, BreakGlassIssueRequest) (BreakGlassIssueResult, error)
}

// BreakGlassIssueAdminRate enters the existing shared rate.admin budget using
// the current primary-session user, never the request's named recipient. Counters
// must be shared with other administrative operations and fail closed when
// unavailable. A retry duration is meaningful only with ErrRateLimited.
type BreakGlassIssueAdminRate interface {
	Configured() bool
	AdmitBreakGlassIssue(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// BreakGlassIssueConfig selects a raw handler, not a feature or canonical
// descriptor. Sessions must read current primary authority. TrustedOrigins are
// exact mapped HTTPS origins; bearer and Referer fallbacks are forbidden.
// Borrowed dependencies must remain alive and concurrency-safe for the handler's
// lifetime. Construction starts no I/O, factor verification or issuance.
type BreakGlassIssueConfig struct {
	Network         identityhttp.NetworkConfig
	TrustedOrigins  []identityhttp.Origin
	Cookie          session.CookiePolicy
	Sessions        *session.SessionService
	AdminRate       BreakGlassIssueAdminRate
	Owner           BreakGlassIssueOwner
	Now             func() time.Time
	MaximumDuration time.Duration
}

type breakGlassIssueHTTP struct {
	config  BreakGlassIssueConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

type breakGlassIssueHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    BreakGlassIssueBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    BreakGlassIssueRequest
}

// NewBreakGlassIssueHandler constructs only the explicit keyed browser handler
// for POST /v1/sso/break-glass/issue. It does not register a route, alter the
// direct/rotate contract, consume a capability, change policy or issue sessions.
// The returned pipeline supports the existing operation-middleware composition.
func NewBreakGlassIssueHandler(c BreakGlassIssueConfig) (http.Handler, error) {
	if !c.Sessions.Configured() || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || len(c.Network.TenantHosts) == 0 {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	// Four scalar fields at their fully JSON-escaped native maxima fit within
	// 8 KiB. Bound them before parsing even if the outer transport allows more.
	limits := c.Network.Limits
	limits.MaximumBodyBytes = min(limits.MaximumBodyBytes, 8192)
	limits.MaximumDecodedBytes = min(limits.MaximumDecodedBytes, 4096)
	limits.MaximumFields = min(limits.MaximumFields, 8)
	limits.MaximumDepth = min(limits.MaximumDepth, 2)
	decoder, err := identityhttp.NewRequestDecoder(limits)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h := breakGlassIssueHTTP{config: c, network: network, decoder: decoder, csrf: csrf, cookie: cookie.Name}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[breakGlassIssueHTTPState]{
		MaximumDuration: c.MaximumDuration, Reject: rejectBreakGlassIssue, Decode: h.decode,
		Authenticate: h.authenticate, Admit: h.admit, Handle: h.execute,
	})
}

func (h breakGlassIssueHTTP) decode(r *http.Request) (breakGlassIssueHTTPState, error) {
	var s breakGlassIssueHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != breakGlassIssuePath || r.URL.EscapedPath() != breakGlassIssuePath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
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
	s.browser = BreakGlassIssueBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	s.request, err = breakGlassIssueDecode(body, key)
	return s, err
}

func (h breakGlassIssueHTTP) authenticate(r *http.Request, s breakGlassIssueHTTPState) (breakGlassIssueHTTPState, error) {
	read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
	if err != nil {
		return s, sso.ErrUnavailable
	}
	bound, err := read.Session.Bindings()
	if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(breakGlassIssueCSRFMaximumAge)) {
		return s, sso.ErrForbidden
	}
	s.read, s.user = read, bound.UserID
	return s, nil
}

func (h breakGlassIssueHTTP) admit(r *http.Request, s breakGlassIssueHTTPState) error {
	retry, err := h.config.AdminRate.AdmitBreakGlassIssue(r.Context(), s.facts, breakGlassIssueOperation, s.user)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return discoveryRateDenial{retry: retry}
	}
	if err != nil || s.read.ValidateAt(h.config.Now()) != nil {
		return sso.ErrUnavailable
	}
	return nil
}

func (h breakGlassIssueHTTP) execute(w http.ResponseWriter, r *http.Request, s breakGlassIssueHTTPState) {
	current := func() bool { return r.Context().Err() == nil && s.read.ValidateAt(h.config.Now()) == nil }
	if !current() {
		rejectBreakGlassIssue(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.config.Owner.IssueBreakGlass(r.Context(), s.browser, s.request)
	if err != nil {
		rejectBreakGlassIssue(w, r, err)
		return
	}
	if !current() || !breakGlassIssueReceiptMatches(s, out.Receipt) {
		rejectBreakGlassIssue(w, r, sso.ErrUnavailable)
		return
	}
	if out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		var outcomeErr error = sso.ErrUnavailable
		if out.Reveal == nil && out.ExpiresAt.IsZero() && out.AuditID == "" && (out.Receipt.Outcome == identity.CommitOutcomeConflict || out.Receipt.Outcome == identity.CommitOutcomeInProgress) {
			outcomeErr = sso.ErrConflict
		}
		rejectBreakGlassIssue(w, r, outcomeErr)
		return
	}
	if out.AuditID != "" && out.AuditID != out.Receipt.AuditEventID {
		rejectBreakGlassIssue(w, r, sso.ErrUnavailable)
		return
	}
	metadata := breakGlassIssueResponse{out.Receipt.Binding.CommandID, "committed", out.Receipt.AuditEventID}
	if out.Reveal == nil && out.ExpiresAt.IsZero() {
		clearSigninHeaders(w)
		w.Header().Del("Content-Length")
		writeDiscoveryJSON(w, http.StatusOK, metadata)
		return
	}
	if out.Reveal == nil || out.AuditID != metadata.AuditID || !breakGlassIssueExpiryValid(h.config.Now(), out.ExpiresAt) {
		rejectBreakGlassIssue(w, r, sso.ErrUnavailable)
		return
	}
	// Snapshot the original safe metadata before giving borrowed native code a
	// callback. No response bytes or headers are committed until Reveal returns.
	base, err := json.Marshal(metadata)
	if err != nil {
		rejectBreakGlassIssue(w, r, sso.ErrUnavailable)
		return
	}
	expiry := out.ExpiresAt
	var wire []byte
	defer func() { clear(wire[:cap(wire)]) }()
	calls := 0
	var callbackErr error
	err = out.Reveal(r.Context(), func(ctx context.Context, proof []byte) error {
		calls++
		if calls != 1 || ctx == nil || ctx.Err() != nil || !current() || !breakGlassIssueExpiryValid(h.config.Now(), expiry) || !breakGlassIssueOpaqueText(proof) {
			callbackErr = sso.ErrUnavailable
			return callbackErr
		}
		wire = breakGlassIssueRevealJSON(base, expiry, proof)
		return nil
	})
	if err != nil || callbackErr != nil || calls != 1 || len(wire) == 0 || !current() || !breakGlassIssueExpiryValid(h.config.Now(), expiry) {
		rejectBreakGlassIssue(w, r, sso.ErrUnavailable)
		return
	}
	clearSigninHeaders(w)
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(wire)
}

func breakGlassIssueReceiptMatches(s breakGlassIssueHTTPState, receipt identity.CommandResult) bool {
	op := identity.FeatureOperation{Owner: "sso", OperationID: breakGlassIssueOperation, SchemaID: breakGlassIssueOperation + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	if receipt.Validate() != nil || receipt.Feature == nil || receipt.Feature.Operation != op {
		return false
	}
	binding := receipt.Binding
	if binding.TenantID != s.browser.TenantID || binding.UserID != s.request.Recipient || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(s.user) || binding.RecordID != string(s.request.OrganizationID) {
		return false
	}
	return receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature.BeforeVersion == s.request.PolicyVersion && receipt.Feature.AfterVersion == s.request.PolicyVersion
}

func breakGlassIssueExpiryValid(now, expiry time.Time) bool {
	// Native issuance exposes whole-second UTC expiry but no issued-at field.
	// Validate the available fixed-lifetime bound, never fabricate original time.
	return !now.IsZero() && expiry.Location() == time.UTC && expiry.UTC().Year() <= 9999 && expiry.Nanosecond() == 0 && now.Before(expiry) && !expiry.After(now.Add(15*time.Minute))
}

func breakGlassIssueOpaqueText(proof []byte) bool {
	if len(proof) == 0 || len(proof) > 4096 {
		return false
	}
	// The native capability owner emits cap1 ASCII token text. Check the bounded
	// text envelope, not its claims, signature or authority, at this handoff.
	for _, b := range proof {
		if b < '!' || b > '~' {
			return false
		}
	}
	return true
}

func breakGlassIssueRevealJSON(metadata []byte, expiry time.Time, proof []byte) []byte {
	// Native text is printable ASCII. Escape only JSON quotes/backslashes while
	// retaining mutable ownership; converting proof to string would leave an
	// immutable secret copy that this adapter could not clear after delivery.
	wire := make([]byte, 0, len(metadata)+2*len(proof)+64)
	wire = append(wire, metadata[:len(metadata)-1]...)
	wire = append(wire, `,"expiresAt":"`...)
	wire = expiry.AppendFormat(wire, time.RFC3339)
	wire = append(wire, `","capability":"`...)
	for _, b := range proof {
		if b == '"' || b == '\\' {
			wire = append(wire, '\\')
		}
		wire = append(wire, b)
	}
	return append(wire, '"', '}')
}

func rejectBreakGlassIssue(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Del("Content-Length")
	writeSigninError(w, r, err)
}

type breakGlassIssueResponse struct {
	CommandID     identity.CommandID `json:"commandID"`
	CommitOutcome string             `json:"commitOutcome"`
	AuditID       string             `json:"auditID,omitempty"`
}
