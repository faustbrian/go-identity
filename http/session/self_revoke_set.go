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

const selfRevokeOtherOperation = "identity.session.revoke-other"
const selfRevokeAllOperation = "identity.session.revoke-all"

// SelfRevokeSetInput retains original cookie custody and the exact authenticated
// source selector. OperationID and CommandID are transport-owned, not client
// inputs. IncludeCurrent and ExpectedSubjectVersion apply only to revoke-all.
// Do not retain, log or persist credential or synchronizer custody.
type SelfRevokeSetInput struct {
	TenantID               identity.TenantID
	Credential             session.Credential
	Proof                  session.CSRFToken
	CurrentSessionID       string
	OperationID            string
	IncludeCurrent         bool
	ExpectedSubjectVersion uint64
	CommandID              identity.CommandID
}

// Format withholds original credential and source custody.
func (SelfRevokeSetInput) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.SelfRevokeSetInput(redacted)")
}

// MarshalJSON denies implicit credential export.
func (SelfRevokeSetInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text or map-key custody export.
func (SelfRevokeSetInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// SelfRevokeSetOwner authenticates original primary cookie custody, checks the
// exact source ID, stored synchronizer, fresh authority and current policy,
// then invokes admission once with the derived subject before one native set
// execution. It must honor admission errors, preserve original deadlines, use
// PrepareRevokeSetWithCSRF and the owned strict-cookie executor, and recheck
// primary state in that transaction. No admin bypass, per-session loop, retained
// callback or replacement mutation is permitted. Calls are concurrency-safe.
type SelfRevokeSetOwner interface {
	RevokeSetWithAdmission(context.Context, SelfRevokeSetInput, func(context.Context, identity.UserID) error) (session.RevokeSetResult, error)
}

// SelfRevokeSetRate borrows the shared secret IP and subject budgets. Every
// attempt, including a zero-count success, spends admission independently;
// admission neither authorizes mutation nor retries an ambiguous command.
type SelfRevokeSetRate interface {
	Configured() bool
	AdmitInspectionIP(context.Context, identityhttp.NetworkFacts, string) (identityhttp.AuthRateResult, error)
	AdmitSessionRevokeSetSubject(context.Context, identityhttp.NetworkFacts, identity.UserID, string) (identityhttp.AuthRateResult, error)
}

// SelfRevokeSetConfig opts into separately selected strict-cookie operations.
// Cookie is the original session's exact deletion policy; optional CSRFCookie
// is its browser-readable synchronizer, never an input authority channel.
// Dependencies are borrowed, bounded and concurrency-safe. MaximumDuration is
// 1ms..30s; earlier request and original authority/freshness deadlines win.
type SelfRevokeSetConfig struct {
	Network         identityhttp.NetworkConfig
	TrustedOrigins  []identityhttp.Origin
	Cookie          session.CookiePolicy
	CSRFCookie      *session.CSRFCookiePolicy
	Native          SelfRevokeSetOwner
	Rate            SelfRevokeSetRate
	MaximumDuration time.Duration
}

// NewSelfRevokeOtherOperation selects only POST /v1/session/revoke-other.
// Strict JSON contains currentSessionID, which must equal the authenticated
// original source. The source survives without renewal or cookie changes.
func NewSelfRevokeOtherOperation(c SelfRevokeSetConfig) (identityhttp.OperationDescriptor, error) {
	return newSelfRevokeSetOperation(c, selfRevokeOtherOperation, "/v1/session/revoke-other")
}

// NewSelfRevokeAllOperation selects only POST /v1/session/revoke-all. Strict
// JSON requires currentSessionID, includeCurrent and expectedSubjectVersion as
// a canonical positive uint64 string. Only confirmed error-free committed
// includeCurrent success deletes the exact configured cookie transport.
func NewSelfRevokeAllOperation(c SelfRevokeSetConfig) (identityhttp.OperationDescriptor, error) {
	return newSelfRevokeSetOperation(c, selfRevokeAllOperation, "/v1/session/revoke-all")
}

func newSelfRevokeSetOperation(c SelfRevokeSetConfig, operation, path string) (identityhttp.OperationDescriptor, error) {
	cookie, err := c.Cookie.DeletionAttributes()
	name := cookie.Name
	if err != nil || adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || name == accountSetBrowserCookieName || strings.HasPrefix(name, "__Host-identity-account-slot-") || name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	deletions := []string{cookie.String()}
	if c.CSRFCookie != nil {
		csrfCookie, err := c.CSRFCookie.DeletionAttributes()
		if err != nil || csrfCookie.Name == name || csrfCookie.Name == accountSetBrowserCookieName || strings.HasPrefix(csrfCookie.Name, "__Host-identity-account-slot-") || csrfCookie.Name == "__Host-identity_impersonation" || csrfCookie.Name == "__Host-identity_impersonation_csrf" {
			return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
		}
		deletions = append(deletions, csrfCookie.String())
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
	h := selfRevokeSetHandler{network: network, decoder: decoder, origin: origin, csrf: csrf, cookie: name, deletions: deletions, native: c.Native, rate: c.Rate, duration: c.MaximumDuration, operation: operation, path: path}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: operation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err == nil {
		op.Wire = selfRevokeSetWire(name, operation)
	}
	return op, err
}

type selfRevokeSetHandler struct {
	network                 *identityhttp.NetworkResolver
	decoder                 *identityhttp.RequestDecoder
	origin                  *identityhttp.OriginGuard
	csrf                    *identityhttp.CSRFDecoder
	cookie, operation, path string
	deletions               []string
	native                  SelfRevokeSetOwner
	rate                    SelfRevokeSetRate
	duration                time.Duration
}

type selfRevokeSetResponse struct {
	CommandID             identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome         string             `json:"commitOutcome"`
	Recovery              *SignOutRecovery   `json:"recovery,omitempty"`
	RevokedCount          *uint32            `json:"revokedCount,omitempty"`
	SubjectVersion        string             `json:"subjectVersion,omitempty"`
	SessionVersion        string             `json:"sessionVersion,omitempty"`
	CurrentSessionRevoked *bool              `json:"currentSessionRevoked,omitempty"`
	Error                 string             `json:"error,omitempty"`
}

func (h selfRevokeSetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var cookies []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.serve(w, r, &cookies) })
	serveSessionCookiesChecked(handler, w, r, func() []string { return cookies }, &readDelivery{})
}

func (h selfRevokeSetHandler) serve(w http.ResponseWriter, r *http.Request, cookies *[]string) {
	out := selfRevokeSetResponse{CommitOutcome: "none"}
	send := func(status int, code string) {
		out.Error = code
		body, err := json.Marshal(out)
		if err != nil {
			response(w, 503, `{"error":"unavailable","commitOutcome":"none"}`)
			return
		}
		response(w, status, string(body))
	}
	if r == nil || r.URL == nil {
		send(400, "invalid_request")
		return
	}
	if r.URL.Path != h.path || r.URL.EscapedPath() != h.path {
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
	debit, err := h.rate.AdmitInspectionIP(ctx, facts, h.operation)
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
	var retry identityhttp.AuthRateResult
	attempted := false
	result, err := h.native.RevokeSetWithAdmission(ctx, input, func(bounded context.Context, user identity.UserID) error {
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
		retry, admissionErr = h.rate.AdmitSessionRevokeSetSubject(bounded, facts, user, h.operation)
		if admissionErr == nil && !retry.Allowed {
			admissionErr = identityhttp.ErrUnavailable
		}
		return admissionErr
	})
	if result.CommandID != "" {
		q := result.Recovery
		if result.CommandID != input.CommandID || q.CommandID != input.CommandID || q.TenantID != input.TenantID || q.UserID != actor || q.ActorID != identity.ActorID(actor) || q.ActorKind != authorization.SubjectUser || q.OperationID != h.operation || q.RecordID != input.CurrentSessionID || q.LinkMode != 0 || q.AnonymousFlowID != "" {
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
	if err != nil || ctx.Err() != nil || result.CommitOutcome != identity.CommitOutcomeCommitted {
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
			status, code := selfRevokeSetError(err)
			if ctx.Err() != nil || err == nil {
				status, code = 503, "unavailable"
			}
			send(status, code)
		}
		return
	}
	if !attempted || result.CommandID == "" || result.RevokedCount > 100000 || result.SubjectVersion == 0 || result.SessionVersion < 2 || result.CurrentSessionRevoked != input.IncludeCurrent || input.IncludeCurrent && result.RevokedCount == 0 || h.operation == selfRevokeAllOperation && result.SubjectVersion != input.ExpectedSubjectVersion {
		send(503, "unavailable")
		return
	}
	out.RevokedCount = &result.RevokedCount
	out.SubjectVersion = strconv.FormatUint(result.SubjectVersion, 10)
	out.SessionVersion = strconv.FormatUint(result.SessionVersion, 10)
	out.CurrentSessionRevoked = &result.CurrentSessionRevoked
	if result.CurrentSessionRevoked {
		*cookies = append([]string(nil), h.deletions...)
		for _, cookie := range *cookies {
			w.Header().Add("Set-Cookie", cookie)
		}
	}
	send(200, "")
}

func selfRevokeSetError(err error) (int, string) {
	if errors.Is(err, session.ErrFreshnessRequired) {
		return http.StatusForbidden, "denied"
	}
	return selfSessionListError(err)
}

func (h selfRevokeSetHandler) decode(r *http.Request) (SelfRevokeSetInput, identityhttp.NetworkFacts, error) {
	var zero SelfRevokeSetInput
	var none identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, none, identityhttp.ErrInvalidInput
	}
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return zero, none, err
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" {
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
	input := SelfRevokeSetInput{TenantID: facts.TenantID(), Credential: credential, OperationID: h.operation}
	if !adminStatusValue(fields["currentSessionID"], &input.CurrentSessionID) || !adminSessionListID(input.CurrentSessionID) {
		return zero, none, identityhttp.ErrInvalidInput
	}
	if h.operation == selfRevokeOtherOperation {
		if len(fields) != 1 {
			return zero, none, identityhttp.ErrInvalidInput
		}
	} else {
		var versionText string
		if len(fields) != 3 || !adminStatusValue(fields["includeCurrent"], &input.IncludeCurrent) || !adminStatusValue(fields["expectedSubjectVersion"], &versionText) {
			return zero, none, identityhttp.ErrInvalidInput
		}
		version, err := strconv.ParseUint(versionText, 10, 64)
		if err != nil || version == 0 || versionText != strconv.FormatUint(version, 10) {
			return zero, none, identityhttp.ErrInvalidInput
		}
		input.ExpectedSubjectVersion = version
	}
	input.Proof, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, none, session.ErrCSRFDenied
	}
	return input, facts, nil
}
