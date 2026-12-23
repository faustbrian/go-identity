package mfahttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

const adminMFAResetOperation = "identity.admin.mfa-reset"
const adminMFAResetPath = "/v1/admin/mfa-reset"

// AdminMFAResetChannel names the target's verified recovery channel the reset
// keeps for a later recovery issuance, with the exact versions the
// administrator observed. It is a correlation, never a trusted assertion: the
// native executor fences every version in its protected Work.
type AdminMFAResetChannel struct {
	IdentifierID               identity.IdentifierID
	Kind                       identity.IdentifierKind
	IdentifierVersion          uint64
	VerificationVersion        uint64
	UserAuthorityVersion       uint64
	IdentifierAuthorityVersion uint64
	CredentialAuthorityVersion uint64
}

// AdminMFAResetService is the exact native durable executor port. Reset must
// authenticate the actual administrator cookie and stored CSRF, enforce
// original freshness, the independently captured approval, the expected factor
// authority, policy and risk, and atomically reset. Exact-key retries return
// the original outcome; errors must retain typed commit ambiguity. Owners are
// borrowed, concurrency-safe and must honor bounded contexts.
type AdminMFAResetService interface {
	Reset(context.Context, session.GetRequest, session.CSRFToken, identity.IdempotencyKey, mfa.AdminMFAResetIntent, mfa.AdminMFAResetApprovalReference, AdminMFAResetChannel) (mfa.AdminMFAResetResult, error)
}

// AdminMFAResetRate is the shared audited rate.admin quota, not actor
// authorization. Successful admission returns zero retry; ErrRateLimited must
// carry 1..60 whole seconds. Other errors and malformed hints fail closed.
type AdminMFAResetRate interface {
	Configured() bool
	AdmitMFAReset(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AdminMFAResetConfig selects the exact native administrative reset leaf.
// Sessions and Native must share actual native authority. Session reads only
// resolve the current actor for scope and quota; Native remains the protected
// authentication, CSRF and approval authority. Approval is captured
// separately, never through this route. Startup policies are copied; owners
// and a concurrent-safe Now are borrowed.
type AdminMFAResetConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Native          AdminMFAResetService
	Rate            AdminMFAResetRate
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format prevents diagnostics from traversing borrowed owners.
func (AdminMFAResetConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("mfahttp.AdminMFAResetConfig(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (AdminMFAResetConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text export.
func (AdminMFAResetConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue exposes only a fixed marker.
func (AdminMFAResetConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.AdminMFAResetConfig(redacted)")
}

type adminMFAResetState struct {
	enableState
	spec     mfa.AdminMFAResetIntentSpec
	intent   mfa.AdminMFAResetIntent
	approval mfa.AdminMFAResetApprovalReference
	channel  AdminMFAResetChannel
}

// NewAdminMFAResetHandler owns only the catalogued POST route without
// registering it. Closed JSON selects the target, factor scope, expected
// factor authority, reason, approval and recovery channel; these are
// correlations, never trusted assertions. Tenant and current actor come only
// from trusted host resolution and the native cookie session. Exactly one
// Idempotency-Key; no Authorization, query, trailers or secret output.
func NewAdminMFAResetHandler(c AdminMFAResetConfig) (http.Handler, error) {
	return NewAdminMFAResetHandlerWithMiddleware(c, nil)
}

// NewAdminMFAResetHandlerWithMiddleware binds hooks to real decode, session
// resolution, shared administrative quota and native reset stages. Unknown
// outcomes require the same key and unchanged inputs; this adapter never
// generates a key or retries itself.
func NewAdminMFAResetHandlerWithMiddleware(c AdminMFAResetConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || enableNil(c.Native) || enableNil(c.Rate) || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	reject := func(w http.ResponseWriter, _ *http.Request, err error) { adminMFAResetWriteFailure(w, err, nil) }
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[adminMFAResetState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (adminMFAResetState, error) {
			s := adminMFAResetState{}
			if r.URL.Path != adminMFAResetPath || r.URL.EscapedPath() != r.URL.Path {
				return s, enableFailure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, enableFailure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, enableFailure{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts = facts
			key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			s.key = key
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.bearer, _, err = decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.csrf, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, enableFailure{status: 403, code: "origin_or_csrf_denied"}
			}
			token, err := session.ParseToken(s.bearer.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.credential, err = session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.spec, s.approval, s.channel, err = adminMFAResetDecode(body, facts.TenantID())
			return s, err
		},
		Authenticate: func(r *http.Request, s adminMFAResetState) (adminMFAResetState, error) {
			read, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: s.credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !read.Authenticated {
				return s, enableFailure{status: 401, code: "denied"}
			}
			b, err := read.Session.Bindings()
			if err != nil || b.TenantID != s.facts.TenantID() || read.ValidateAt(c.Now()) != nil {
				return s, identityhttp.ErrUnavailable
			}
			s.read, s.user = read, b.UserID
			spec := s.spec
			spec.AdministratorID = identity.ActorID(b.UserID)
			s.intent, err = mfa.NewAdminMFAResetIntent(spec)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Admit: func(r *http.Request, s adminMFAResetState) error {
			retry, err := c.Rate.AdmitMFAReset(r.Context(), s.facts, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
				return enableFailure{status: 429, code: "rate_limited", retry: retry}
			}
			if err != nil || retry != 0 || s.read.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s adminMFAResetState) {
			if s.read.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			result, err := c.Native.Reset(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: s.credential}, s.csrf, s.key, s.intent, s.approval, s.channel)
			adminMFAResetWriteOutcome(w, result, err)
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}

func adminMFAResetDecode(body map[string]json.RawMessage, tenant identity.TenantID) (mfa.AdminMFAResetIntentSpec, mfa.AdminMFAResetApprovalReference, AdminMFAResetChannel, error) {
	bad := func() (mfa.AdminMFAResetIntentSpec, mfa.AdminMFAResetApprovalReference, AdminMFAResetChannel, error) {
		return mfa.AdminMFAResetIntentSpec{}, mfa.AdminMFAResetApprovalReference{}, AdminMFAResetChannel{}, identityhttp.ErrInvalidInput
	}
	var approval, target, kind string
	var spec mfa.AdminMFAResetIntentSpec
	var channel AdminMFAResetChannel
	spec.TenantID = tenant
	fields := map[string]any{
		"approvalReference": &approval, "targetSubjectID": &spec.UserID, "approverID": &spec.ApproverID, "target": &target, "factorID": &spec.FactorID,
		"expectedAuthorityVersion": &spec.ExpectedAuthorityVersion, "reason": &spec.Reason,
		"identifierKind": &kind, "identifierID": &channel.IdentifierID, "identifierVersion": &channel.IdentifierVersion, "verificationVersion": &channel.VerificationVersion,
		"userAuthorityVersion": &channel.UserAuthorityVersion, "identifierAuthorityVersion": &channel.IdentifierAuthorityVersion, "credentialAuthorityVersion": &channel.CredentialAuthorityVersion,
	}
	// factorID is present for exactly one factor and absent for all factors.
	if len(body) != len(fields) && len(body) != len(fields)-1 {
		return bad()
	}
	for name, raw := range body {
		dst, ok := fields[name]
		if !ok || json.Unmarshal(raw, dst) != nil {
			return bad()
		}
	}
	_, hasFactor := body["factorID"]
	switch {
	case target == "one" && hasFactor && len(body) == len(fields):
		spec.Target = mfa.OneFactor
	case target == "all" && !hasFactor && len(body) == len(fields)-1:
		spec.Target = mfa.AllFactors
	default:
		return bad()
	}
	switch kind {
	case "email":
		channel.Kind = identity.IdentifierEmail
	case "phone":
		channel.Kind = identity.IdentifierPhone
	default:
		return bad()
	}
	ref, err := mfa.ParseAdminMFAResetApprovalReference(approval)
	if err != nil {
		return bad()
	}
	return spec, ref, channel, nil
}

// adminMFAResetJournaledAbort reports an outage, cancellation or deadline the
// native owner journaled with a valid not-committed result: a proven
// non-commit, so the client sends again with a new key instead of repeating
// the same key forever. Without that result the outcome stays unknown.
func adminMFAResetJournaledAbort(result mfa.AdminMFAResetResult, err error) bool {
	var unavailable identity.UnavailableError
	var cancelled identity.CancelledError
	var deadline identity.DeadlineExceededError
	aborted := errors.As(err, &unavailable) || errors.As(err, &cancelled) || errors.As(err, &deadline)
	return aborted && result.Outcome == identity.CommitOutcomeNotCommitted && result.Validate() == nil
}

// adminMFAResetWriteOutcome answers only once the native executor was
// entered. A valid committed result is 200 whatever happens after the call.
// A typed definite refusal keeps its class; a proven non-commit without a
// class is 503 (send again with a new key); in progress is 202 (repeat the
// same key); anything else, including a typed ambiguity or an outcome this
// adapter cannot prove, is 202 unknown, so a committed reset is never
// reported as failed.
func adminMFAResetWriteOutcome(w http.ResponseWriter, result mfa.AdminMFAResetResult, err error) {
	valid := err == nil && result.Validate() == nil
	out := map[string]any{"commitOutcome": "unknown"}
	if valid {
		out["commandID"] = result.CommandID
	}
	var unknown identity.UnknownCommitError
	var busy identity.InProgressError
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var denied identity.ProofDeniedError
	var conflict identity.ConflictError
	command := func(id identity.CommandID) {
		if _, parseErr := identity.ParseCommandID(string(id)); parseErr == nil {
			out["commandID"] = id
		}
	}
	switch {
	case valid && result.Outcome == identity.CommitOutcomeCommitted:
		out["commitOutcome"], out["reset"], out["authorityVersion"] = "committed", true, result.AuthorityVersion
		_ = json.NewEncoder(w).Encode(out)
		return
	case errors.As(err, &busy):
		command(busy.CommandID)
		out["commitOutcome"] = "in_progress"
		adminMFAResetWriteFailure(w, enableFailure{status: http.StatusAccepted, code: "in_progress", retry: busy.RetryAfter}, out)
		return
	case valid && result.Outcome == identity.CommitOutcomeInProgress:
		out["commitOutcome"] = "in_progress"
		adminMFAResetWriteFailure(w, enableFailure{status: http.StatusAccepted, code: "in_progress"}, out)
		return
	case errors.As(err, &unknown):
		command(unknown.CommandID)
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput), errors.As(err, &invalid),
		errors.As(err, &forbidden), errors.As(err, &denied):
		out["commitOutcome"] = "none"
		adminMFAResetWriteFailure(w, err, out)
		return
	case errors.As(err, &conflict):
		command(conflict.CommandID)
		out["commitOutcome"] = "conflict"
		adminMFAResetWriteFailure(w, err, out)
		return
	case valid && result.Outcome == identity.CommitOutcomeConflict:
		out["commitOutcome"] = "conflict"
		adminMFAResetWriteFailure(w, identity.ConflictError{}, out)
		return
	case valid && result.Outcome == identity.CommitOutcomeNotCommitted, adminMFAResetJournaledAbort(result, err):
		out["commitOutcome"], out["commandID"] = "not_committed", result.CommandID
		adminMFAResetWriteFailure(w, enableFailure{status: http.StatusServiceUnavailable, code: "not_committed"}, out)
		return
	}
	adminMFAResetWriteFailure(w, enableFailure{status: http.StatusAccepted, code: "unknown"}, out)
}

func adminMFAResetWriteFailure(w http.ResponseWriter, err error, out map[string]any) {
	if out == nil {
		out = map[string]any{"commitOutcome": "none"}
	}
	failure := enableFailure{status: 503, code: "unavailable"}
	var specific enableFailure
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var denied identity.ProofDeniedError
	var conflict identity.ConflictError
	switch {
	case errors.As(err, &specific):
		failure = specific
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput), errors.As(err, &invalid):
		failure = enableFailure{status: 400, code: "invalid_request"}
	case errors.As(err, &forbidden), errors.As(err, &denied):
		failure = enableFailure{status: 403, code: "denied"}
	case errors.As(err, &conflict):
		failure = enableFailure{status: 409, code: "conflict"}
	}
	if failure.status == 405 {
		w.Header().Set("Allow", http.MethodPost)
	}
	if failure.retry > 0 && failure.retry <= time.Minute {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((failure.retry+time.Second-1)/time.Second), 10))
	}
	out["error"] = failure.code
	w.WriteHeader(failure.status)
	_ = json.NewEncoder(w).Encode(out)
}
