package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const selfRevokeOperation = "identity.session.revoke-one"
const selfRevokePath = "/v1/session/revoke-one"

// SelfRevokeInput retains original cookie custody and an exact owned target.
// CommandID is generated once by the transport, never accepted from the client.
// Do not persist or log this request; recovery contains no credential material.
type SelfRevokeInput struct {
	TenantID        identity.TenantID
	Credential      session.Credential
	Proof           session.CSRFToken
	SessionID       string
	ExpectedVersion uint64
	CommandID       identity.CommandID
}

// Format withholds original credential and target custody.
func (SelfRevokeInput) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.SelfRevokeInput(redacted)")
}

// MarshalJSON rejects implicit credential export.
func (SelfRevokeInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText rejects implicit text or map-key custody export.
func (SelfRevokeInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// SelfRevokeResult separates confirmed mutation, retained inactive no-op, and
// original durable command observation. Errors invalidate success, not recovery.
type SelfRevokeResult struct {
	Revoked, AlreadyRevoked bool
	CommandID               identity.CommandID
	CommitOutcome           identity.CommitOutcome
	RetryAfter              time.Duration
	Recovery                identity.RecoveryQuery
}

// SelfRevokeOwner checks original primary authentication, stored synchronizer,
// exact target ownership/version and current policy before mutation. It invokes
// admission once with the derived subject, honors its error and never retains
// it. Implementations preserve original deadlines and are concurrency-safe.
type SelfRevokeOwner interface {
	RevokeWithAdmission(context.Context, SelfRevokeInput, func(context.Context, identity.UserID) error) (SelfRevokeResult, error)
}

// SelfRevokeRate borrows the shared native secret budgets. IP admission occurs
// before primary reads; subject admission follows verified original custody.
// Neither admission authorizes mutation or retries an ambiguous native command.
type SelfRevokeRate interface {
	Configured() bool
	AdmitInspectionIP(context.Context, identityhttp.NetworkFacts, string) (identityhttp.AuthRateResult, error)
	AdmitSessionRevokeOneSubject(context.Context, identityhttp.NetworkFacts, identity.UserID) (identityhttp.AuthRateResult, error)
}

// SelfRevokeConfig opts into one ordinary-cookie operation. Dependencies are
// borrowed, bounded and concurrency-safe. Duration is 1ms..30s; earlier request
// and original primary admission deadlines win. Construction performs no IO.
type SelfRevokeConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             SelfRevokeOwner
	Rate               SelfRevokeRate
	MaximumDuration    time.Duration
}

// NewSelfRevokeOperation constructs only POST /v1/session/revoke-one. Strict
// JSON contains sessionID and positive expectedVersion. It requires the exact
// original cookie, stored-session X-CSRF-Token and mapped trusted HTTPS Origin.
// It never changes cookies, retries mutation, or converts ambiguity to success.
func NewSelfRevokeOperation(c SelfRevokeConfig) (identityhttp.OperationDescriptor, error) {
	name := c.OriginalCookieName
	if adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		!strings.HasPrefix(name, "__Host-") || len(name) <= 7 || len(name) > 128 || name == accountSetBrowserCookieName || strings.HasPrefix(name, "__Host-identity-account-slot-") ||
		name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" || (&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true}).Valid() != nil {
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
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := selfRevokeHandler{network: network, decoder: decoder, origin: origin, csrf: csrf, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: selfRevokeOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err == nil {
		op.Wire = selfRevokeWire(name)
	}
	return op, err
}

type selfRevokeHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origin   *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   SelfRevokeOwner
	rate     SelfRevokeRate
	duration time.Duration
}
type selfRevokeResponse struct {
	Disposition   string             `json:"disposition,omitempty"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome string             `json:"commitOutcome"`
	Recovery      *SignOutRecovery   `json:"recovery,omitempty"`
	Error         string             `json:"error,omitempty"`
}

func (h selfRevokeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	delivery := &readDelivery{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.serve(w, r) })
	serveSessionCookiesChecked(handler, w, r, func() []string { return nil }, delivery)
}
func writeSelfRevoke(w http.ResponseWriter, status int, out selfRevokeResponse) {
	body, err := json.Marshal(out)
	if err != nil {
		response(w, 503, `{"error":"unavailable","commitOutcome":"none"}`)
		return
	}
	response(w, status, string(body))
}
func (h selfRevokeHandler) serve(w http.ResponseWriter, r *http.Request) {
	out := selfRevokeResponse{CommitOutcome: "none"}
	send := func(status int, code string) { out.Error = code; writeSelfRevoke(w, status, out) }
	if r == nil || r.URL == nil {
		send(400, "invalid_request")
		return
	}
	if r.URL.Path != selfRevokePath || r.URL.EscapedPath() != selfRevokePath {
		send(404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		send(405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := selfSessionListError(err)
		send(status, code)
		return
	}
	debit, err := h.rate.AdmitInspectionIP(ctx, facts, selfRevokeOperation)
	if err != nil || !debit.Allowed || ctx.Err() != nil {
		selfRevokeRateError(w, send, debit, err)
		return
	}
	input.CommandID, err = identity.NewCommandID()
	if err != nil {
		send(503, "unavailable")
		return
	}
	var actor identity.UserID
	var admissionErr error
	attempted := false
	var retry identityhttp.AuthRateResult
	result, err := h.native.RevokeWithAdmission(ctx, input, func(bounded context.Context, user identity.UserID) error {
		deadline, outer := time.Time{}, time.Time{}
		if bounded != nil {
			deadline, _ = bounded.Deadline()
		}
		outer, _ = ctx.Deadline()
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || deadline.IsZero() || deadline.After(outer) || !adminSessionListID(string(user)) {
			attempted = true
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		attempted = true
		actor = user
		retry, admissionErr = h.rate.AdmitSessionRevokeOneSubject(bounded, facts, user)
		if admissionErr == nil && !retry.Allowed {
			admissionErr = identityhttp.ErrUnavailable
		}
		return admissionErr
	})
	if result.CommandID != "" {
		q := result.Recovery
		if result.CommandID != input.CommandID || q.CommandID != input.CommandID || q.TenantID != input.TenantID || q.UserID != actor || q.ActorID != identity.ActorID(actor) || q.ActorKind != authorization.SubjectUser || q.OperationID != selfRevokeOperation || q.RecordID != input.SessionID || q.LinkMode != 0 || q.AnonymousFlowID != "" {
			// An answer that names a command but does not match the original
			// may still have committed it, so its outcome is unknown.
			out.CommandID, out.CommitOutcome = input.CommandID, logoutOutcome(identity.CommitOutcomeUnknown)
			send(503, "unavailable")
			return
		}
		out.CommandID = result.CommandID
		out.CommitOutcome = logoutOutcome(result.CommitOutcome)
		out.Recovery = &SignOutRecovery{CommandID: q.CommandID, TenantID: q.TenantID, UserID: q.UserID, ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: q.OperationID, RecordID: q.RecordID}
	}
	if admissionErr != nil {
		selfRevokeRateError(w, send, retry, admissionErr)
		return
	}
	if err != nil || ctx.Err() != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) && ctx.Err() == nil {
			send(409, "conflict")
			return
		}
		switch result.CommitOutcome {
		case identity.CommitOutcomeConflict:
			send(409, "conflict")
		case identity.CommitOutcomeInProgress:
			refreshRetryAfter(w, result.RetryAfter)
			send(409, "in_progress")
		default:
			status, code := selfSessionListError(err)
			if ctx.Err() != nil {
				status, code = 503, "unavailable"
			}
			send(status, code)
		}
		return
	}
	confirmedMutation := result.Revoked && result.CommandID != "" && result.CommitOutcome == identity.CommitOutcomeCommitted
	confirmedNoop := result.AlreadyRevoked && result.CommandID == "" && result.CommitOutcome == identity.CommitOutcomeInvalid
	if !attempted || result.Revoked == result.AlreadyRevoked || (!confirmedMutation && !confirmedNoop) {
		send(503, "unavailable")
		return
	}
	out.Disposition = "revoked"
	if result.AlreadyRevoked {
		out.Disposition = "already-revoked"
	}
	send(200, "")
}
func selfRevokeRateError(w http.ResponseWriter, send func(int, string), out identityhttp.AuthRateResult, err error) {
	if errors.Is(err, identityhttp.ErrRateLimited) && out.RetryAfter > 0 {
		seconds := (out.RetryAfter + time.Second - 1) / time.Second
		w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
		send(429, "rate_limited")
		return
	}
	send(503, "unavailable")
}
func (h selfRevokeHandler) decode(r *http.Request) (SelfRevokeInput, identityhttp.NetworkFacts, error) {
	var zero SelfRevokeInput
	var none identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, none, identityhttp.ErrInvalidInput
	}
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return zero, none, err
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		return zero, none, adminStatusMisdirected{}
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" {
		return zero, none, adminStatusMisdirected{}
	}
	if _, err := h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return zero, none, err
	}
	bearer, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return zero, none, err
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return zero, none, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, none, identityhttp.ErrInvalidInput
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return zero, none, err
	}
	var id string
	var versionText string
	if len(fields) != 2 || !adminStatusValue(fields["sessionID"], &id) || !adminSessionListID(id) || !adminStatusValue(fields["expectedVersion"], &versionText) {
		return zero, none, identityhttp.ErrInvalidInput
	}
	version, versionErr := strconv.ParseUint(versionText, 10, 64)
	if versionErr != nil || version == 0 || version == ^uint64(0) || versionText != strconv.FormatUint(version, 10) {
		return zero, none, identityhttp.ErrInvalidInput
	}
	proof, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, none, session.ErrCSRFDenied
	}
	return SelfRevokeInput{TenantID: facts.TenantID(), Credential: credential, Proof: proof, SessionID: id, ExpectedVersion: version}, facts, nil
}
