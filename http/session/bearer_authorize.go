package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	bearerAuthorizeOperation = "identity.session.bearer-authorize"
	bearerAuthorizePath      = "/v1/session/bearer-authorize"
)

// BearerAuthorizeRateLimiter borrows the shared secret IP budget. This admission
// precedes native source authentication; the native owner retains the separate
// authenticated command/subject budget. It grants no authorization itself.
type BearerAuthorizeRateLimiter interface {
	Configured() bool
	AdmitSessionBearerAuthorizeIP(context.Context, identityhttp.NetworkFacts) (identityhttp.AuthRateResult, error)
}

// BearerAuthorizeConfig explicitly selects the original browser cookie and exact
// initiating Origin, plus the independently trusted target audience/origin and
// reveal transport. Authorize must adapt the native bearer authorizer, retaining
// its original cookie/CSRF authentication, freshness, non-impersonation, current
// session:bearer-issue permission, keyed command and commit fences. No fallback,
// default authorizer or session reader is installed. Dependencies are borrowed,
// concurrency-safe and context-bounded and must outlive requests. Now is a trusted
// prompt clock for delivery only; MaximumDuration is 1ms..30s.
type BearerAuthorizeConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Target          session.BearerIssuanceTarget
	Rate            BearerAuthorizeRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
	Authorize       func(context.Context, BearerAuthorizeInput) (BearerAuthorization, error)
}

// BearerAuthorizeInput borrows exact original browser custody and bounded intent.
// Origin/Network and Source.TenantID come only from trusted ingress. Parsing is
// not authentication; the native owner must verify the cookie and synchronizer
// against its original source and enforce every intent binding in its command.
// No caller-selected command identity, principal or pre-auth profile exists.
type BearerAuthorizeInput struct {
	Source  session.GetRequest
	CSRF    session.CSRFToken
	Origin  string
	Network netip.Addr
	Intent  session.BearerAuthorizeRequest
}

// BearerAuthorization is the native owner's exact original outcome. Receipt
// must describe this tenant/source/version and operation. Only a newly
// acknowledged commit may contain continuation custody; replay and unknown
// outcomes return none. Structural construction does not prove a durable commit.
type BearerAuthorization struct {
	Receipt       identity.CommandResult
	Authorization session.BearerAuthorizeResult
	Replayed      bool
}

// Format redacts original browser credentials and retry-key custody.
func (BearerAuthorizeInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.BearerAuthorizeInput(redacted)")
}

// MarshalJSON denies implicit serialization of borrowed browser authority.
func (BearerAuthorizeInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text or map-key disclosure.
func (BearerAuthorizeInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// Format redacts the private native outcome and continuation custody.
func (BearerAuthorization) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.BearerAuthorization(redacted)")
}

// MarshalJSON denies implicit continuation or receipt disclosure.
func (BearerAuthorization) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text or map-key disclosure.
func (BearerAuthorization) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

type bearerAuthorizeIngress struct {
	facts    identityhttp.NetworkFacts
	input    BearerAuthorizeInput
	delivery *bearerIssueDelivery
}

// NewBearerAuthorizeOperation constructs only POST /v1/session/bearer-authorize
// without registering a route or performing I/O. It requires the selected
// original cookie, exact Origin, synchronizer header and original 16..128-byte
// Idempotency-Key. Strict JSON contains sessionID, sessionVersion, audience,
// origin, lifetimeSeconds (1..900) and transport (body or response-header), all
// matched to the immutable trusted target. Authorization, query, trailer and
// alternate credential channels deny. The native owner is the only authorizer.
// Only its exact newly committed result reveals one continuation/expiry/fixed
// issue path in no-store JSON. No response issues a bearer or changes cookies or
// session state. This leaf is not native issuance or complete Reference wiring.
func NewBearerAuthorizeOperation(c BearerAuthorizeConfig) (identityhttp.OperationDescriptor, error) {
	if c.Authorize == nil || adminStatusMissing(c.Rate) || !c.Rate.Configured() || c.Now == nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	if _, err = session.NewBearerIssuanceTarget(c.Target.Origin(), c.Target.Audience(), c.Target.Transport()); err != nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[bearerAuthorizeIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (bearerAuthorizeIngress, error) {
			return decodeBearerAuthorize(r, c, network, decoder, origins, csrf, cookie.Name)
		},
		Authenticate: func(_ *http.Request, in bearerAuthorizeIngress) (bearerAuthorizeIngress, error) { return in, nil },
		Admit: func(r *http.Request, in bearerAuthorizeIngress) error {
			out, err := c.Rate.AdmitSessionBearerAuthorizeIP(r.Context(), in.facts)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || r.Context().Err() != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectBearerIssue(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in bearerAuthorizeIngress) {
			handleBearerAuthorize(w, r.Context(), c, in)
		},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	// The incumbent bearer response owner provides no-store, cookie/header
	// isolation and a final cancellation/expiry check on every commitment path.
	handler := &protectedPipeline{pipeline: pipeline, serve: serveBearerAuthorizeResponse}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: bearerAuthorizeOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 8192})
	if err == nil {
		op.Wire = bearerAuthorizeWire(cookie.Name)
	}
	return op, err
}

func decodeBearerAuthorize(r *http.Request, c BearerAuthorizeConfig, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origins *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder, cookieName string) (bearerAuthorizeIngress, error) {
	var zero bearerAuthorizeIngress
	if r.URL.Path != bearerAuthorizePath || r.URL.EscapedPath() != bearerAuthorizePath {
		return zero, getFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return zero, getFailure{status: 405, code: "method_not_allowed", allow: http.MethodPost}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	for name := range r.Header {
		if strings.EqualFold(name, bearerIssueTokenHeader) || strings.EqualFold(name, bearerIssueExpiryHeader) ||
			strings.EqualFold(name, "X-Identity-Session-Bearer-Transport") || strings.EqualFold(name, "X-Session-Transport") {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	var rawKey string
	for name, values := range r.Header {
		if strings.EqualFold(name, "Idempotency-Key") {
			rawKey = values[0]
		}
	}
	key, err := session.NewBearerAuthorizeKey([]byte(rawKey))
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" {
		return zero, getFailure{status: 421, code: "misdirected_request"}
	}
	if _, err = origins.CheckBound(r, c.Origin); err != nil {
		return zero, getFailure{status: 403, code: "origin_denied"}
	}
	wire, present, err := decoder.CookieBearer(r, cookieName, identityhttp.HeaderOptional)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if !present {
		return zero, getFailure{status: 403, code: "issuance_denied"}
	}
	token, err := session.ParseToken(wire.Token())
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	synchronizer, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, getFailure{status: 403, code: "origin_denied"}
	}
	// Exact map keys avoid encoding/json's case-insensitive struct matching;
	// the shared decoder owns duplicate, UTF-8, framing and allocation limits.
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(body) != 6 || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	var sessionID, audience, origin string
	var version uint64
	var lifetime int
	var transport session.BearerTransport
	for _, field := range []struct {
		name  string
		value any
	}{{"sessionID", &sessionID}, {"sessionVersion", &version}, {"audience", &audience}, {"origin", &origin}, {"lifetimeSeconds", &lifetime}, {"transport", &transport}} {
		value, ok := body[field.name]
		if !ok || string(value) == "null" || json.Unmarshal(value, field.value) != nil {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	if lifetime < 1 || lifetime > 900 {
		return zero, identityhttp.ErrInvalidInput
	}
	intent := session.BearerAuthorizeRequest{SessionID: sessionID, SessionVersion: session.SessionVersion(version), Audience: audience, Origin: origin, Lifetime: time.Duration(lifetime) * time.Second, Transport: transport, IdempotencyKey: key}
	if intent.Validate(c.Target) != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	delivery, ok := r.Context().Value(bearerIssueDeliveryKey{}).(*bearerIssueDelivery)
	if !ok {
		return zero, identityhttp.ErrUnavailable
	}
	return bearerAuthorizeIngress{facts: facts, delivery: delivery, input: BearerAuthorizeInput{Source: session.GetRequest{TenantID: facts.TenantID(), Credential: credential}, CSRF: synchronizer, Origin: string(c.Origin), Network: facts.ClientIP(), Intent: intent}}, nil
}

func handleBearerAuthorize(w http.ResponseWriter, ctx context.Context, c BearerAuthorizeConfig, in bearerAuthorizeIngress) {
	out, err := c.Authorize(ctx, in.input)
	if err != nil {
		rejectBearerIssue(w, err)
		return
	}
	if out.Replayed {
		rejectBearerIssue(w, identity.ConflictError{})
		return
	}
	if out.Receipt.Outcome == identity.CommitOutcomeUnknown {
		rejectBearerIssue(w, identity.UnknownCommitError{})
		return
	}
	op := identity.FeatureOperation{Owner: "identity/session", OperationID: bearerAuthorizeOperation, SchemaID: "session-bearer-authorize", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	receipt := out.Receipt
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.TenantID != in.facts.TenantID() || receipt.Binding.OperationID != op.OperationID || receipt.Binding.RecordID != in.input.Intent.SessionID || receipt.Binding.ActorKind != authorization.SubjectUser || string(receipt.Binding.ActorID) != string(receipt.Binding.UserID) || receipt.Feature == nil || receipt.Feature.Operation != op || receipt.Feature.BeforeVersion != uint64(in.input.Intent.SessionVersion) || receipt.Feature.AfterVersion != uint64(in.input.Intent.SessionVersion) {
		rejectBearerIssue(w, identityhttp.ErrUnavailable)
		return
	}
	now := c.Now()
	expires := out.Authorization.ExpiresAt
	// REFERENCE_CONFIGURATION.md struct:ref.session.bearer_issuance bounds the
	// continuation to 60 seconds; HTTP never extends or substitutes that deadline.
	// The deadline is delivered in UTC, so its UTC year must stay within 0
	// through 9999, or it would fail to encode after the one-time reveal.
	if ctx.Err() != nil || now.IsZero() || !now.Before(expires) || expires.After(now.Add(time.Minute)) || expires.UTC().Year() < 0 || expires.UTC().Year() > 9999 {
		rejectBearerIssue(w, identityhttp.ErrUnavailable)
		return
	}
	continuation, err := out.Authorization.Continuation.Reveal()
	if err != nil {
		rejectBearerIssue(w, identityhttp.ErrUnavailable)
		return
	}
	in.delivery.check.valid = func() bool { now := c.Now(); return ctx.Err() == nil && !now.IsZero() && now.Before(expires) }
	body, err := json.Marshal(struct {
		Continuation string    `json:"continuation"`
		ExpiresAt    time.Time `json:"expires_at"`
		IssuePath    string    `json:"issue_path"`
	}{continuation, expires.UTC(), bearerIssuePath})
	defer clear(body)
	if err != nil {
		rejectBearerIssue(w, identityhttp.ErrUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func serveBearerAuthorizeResponse(pipeline http.Handler, w http.ResponseWriter, r *http.Request) {
	serveBearerIssueResponse(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r != nil {
			if delivery, ok := r.Context().Value(bearerIssueDeliveryKey{}).(*bearerIssueDelivery); ok {
				delivery.check.protectSynchronizer = true
			}
		}
		pipeline.ServeHTTP(w, r)
	}), w, r)
}
