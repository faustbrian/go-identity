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

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

const adminRecoveryIssueOperation = "identity.admin.mfa-recovery-issue"
const adminRecoveryIssuePath = "/v1/admin/mfa-recovery-issue"

// AdminMFARecoveryIssueService is the exact native durable executor port. Issue
// must authenticate the actual administrator cookie and stored CSRF, enforce
// original freshness, independently captured approval, committed reset, exact
// current verified channel, policy and risk, and atomically issue and enqueue.
// It returns no capability. Exact-key retries recover original preparation and
// effects; errors must retain typed commit ambiguity. Owners are borrowed,
// concurrency-safe and must honor bounded contexts.
type AdminMFARecoveryIssueService interface {
	Issue(context.Context, session.GetRequest, session.CSRFToken, identity.IdempotencyKey, mfa.AdminMFARecoveryIssueIntent, mfa.AdminMFARecoveryIssueApprovalReference, string) (identity.CommandResult, error)
}

// AdminMFARecoveryIssueRate is the shared audited rate.admin quota, not actor
// authorization. Successful admission returns zero retry; ErrRateLimited must
// carry 1..60 whole seconds. Other errors and malformed hints fail closed.
type AdminMFARecoveryIssueRate interface {
	Configured() bool
	AdmitMFARecoveryIssue(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AdminMFARecoveryIssueConfig selects the exact native recovery issuance leaf.
// Sessions and Native must share actual native authority. Session reads only
// resolve the current actor for scope and quota; Native remains the protected
// authentication/CSRF/approval authority. Lifetime, methods, signing, channel
// policy and independent-approval requirement are never browser inputs.
// Startup policies are copied; owners and prompt concurrent Now are borrowed.
type AdminMFARecoveryIssueConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Native          AdminMFARecoveryIssueService
	Rate            AdminMFARecoveryIssueRate
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format prevents diagnostics from traversing borrowed owners.
func (AdminMFARecoveryIssueConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfahttp.AdminMFARecoveryIssueConfig(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (AdminMFARecoveryIssueConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text export.
func (AdminMFARecoveryIssueConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue exposes only a fixed marker.
func (AdminMFARecoveryIssueConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.AdminMFARecoveryIssueConfig(redacted)")
}

type adminRecoveryIssueState struct {
	enableState
	clientCommand identity.CommandID
	spec          mfa.AdminMFARecoveryIssueIntentSpec
	intent        mfa.AdminMFARecoveryIssueIntent
	approval      mfa.AdminMFARecoveryIssueApprovalReference
}

// NewAdminMFARecoveryIssueHandler owns only the catalogued POST route without
// registering it. Closed JSON selects an original reset/channel and approval;
// these are correlations, never trusted assertions. Tenant and current actor
// come exclusively from trusted host resolution and the native cookie session.
// No Authorization, Idempotency-Key, query, trailers, policy or secret output.
func NewAdminMFARecoveryIssueHandler(c AdminMFARecoveryIssueConfig) (http.Handler, error) {
	return NewAdminMFARecoveryIssueHandlerWithMiddleware(c, nil)
}

// NewAdminMFARecoveryIssueHandlerWithMiddleware binds hooks to real decode,
// session resolution, shared administrative quota and native issuance stages.
// Unknown outcomes require the same client command and unchanged inputs. A
// deliberate rotation needs a fresh client command AND fresh independent
// issuance approval; this adapter never generates either or retries itself.
func NewAdminMFARecoveryIssueHandlerWithMiddleware(c AdminMFARecoveryIssueConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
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
	reject := func(w http.ResponseWriter, _ *http.Request, err error) { adminRecoveryIssueWriteFailure(w, err, nil) }
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[adminRecoveryIssueState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (adminRecoveryIssueState, error) {
			s := adminRecoveryIssueState{}
			if r.URL.Path != adminRecoveryIssuePath || r.URL.EscapedPath() != r.URL.Path {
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
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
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
			s.clientCommand, s.spec, s.approval, err = adminRecoveryIssueDecode(body, facts.TenantID())
			return s, err
		},
		Authenticate: func(r *http.Request, s adminRecoveryIssueState) (adminRecoveryIssueState, error) {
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
			s.intent, err = mfa.NewAdminMFARecoveryIssueIntent(spec)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			// The client command is only retry correlation. Native prepared-key
			// admission owns its distinct durable command ID. Never hash intent
			// here: same correlation with changed intent must conflict, not rotate.
			s.key, err = identity.NewIdempotencyKey([]byte("identity.admin.mfa-recovery-issue.http.v1." + string(s.clientCommand)))
			return s, err
		},
		Admit: func(r *http.Request, s adminRecoveryIssueState) error {
			retry, err := c.Rate.AdmitMFARecoveryIssue(r.Context(), s.facts, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
				return enableFailure{status: 429, code: "rate_limited", retry: retry}
			}
			if err != nil || retry != 0 || s.read.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s adminRecoveryIssueState) {
			if s.read.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			result, err := c.Native.Issue(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: s.credential}, s.csrf, s.key, s.intent, s.approval, s.facts.ClientIP().String())
			out := adminRecoveryIssueObservation(s, result, err)
			if err != nil {
				adminRecoveryIssueWriteFailure(w, err, out)
				return
			}
			// A valid receipt is the native answer: a context or session that
			// ends after the call must not report a committed issuance as failed.
			if !adminRecoveryIssueReceipt(s, result) {
				adminRecoveryIssueWriteFailure(w, identityhttp.ErrUnavailable, out)
				return
			}
			switch result.Outcome {
			case identity.CommitOutcomeCommitted:
				out["queued"] = true
				_ = json.NewEncoder(w).Encode(out)
			case identity.CommitOutcomeConflict:
				adminRecoveryIssueWriteFailure(w, identity.ConflictError{}, out)
			case identity.CommitOutcomeInProgress:
				adminRecoveryIssueWriteFailure(w, identity.InProgressError{RetryAfter: result.RetryAfter}, out)
			case identity.CommitOutcomeNotCommitted:
				adminRecoveryIssueWriteFailure(w, enableFailure{status: 409, code: "not_committed"}, out)
			case identity.CommitOutcomeInvalid, identity.CommitOutcomeUnknown:
				fallthrough
			default:
				adminRecoveryIssueWriteFailure(w, identityhttp.ErrUnavailable, out)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}

func adminRecoveryIssueDecode(body map[string]json.RawMessage, tenant identity.TenantID) (identity.CommandID, mfa.AdminMFARecoveryIssueIntentSpec, mfa.AdminMFARecoveryIssueApprovalReference, error) {
	bad := func() (identity.CommandID, mfa.AdminMFARecoveryIssueIntentSpec, mfa.AdminMFARecoveryIssueApprovalReference, error) {
		return "", mfa.AdminMFARecoveryIssueIntentSpec{}, mfa.AdminMFARecoveryIssueApprovalReference{}, identityhttp.ErrInvalidInput
	}
	if len(body) != 13 {
		return bad()
	}
	var command, approval string
	var spec mfa.AdminMFARecoveryIssueIntentSpec
	spec.TenantID = tenant
	fields := map[string]any{"commandID": &command, "approvalReference": &approval, "targetSubjectID": &spec.UserID, "approverID": &spec.ApproverID, "reason": &spec.Reason, "resetCommandID": &spec.ResetCommandID, "resetFactorAuthorityVersion": &spec.ResetFactorAuthorityVersion, "resetCascadeID": &spec.ResetCascadeID, "resetCascadeGeneration": &spec.ResetCascadeGeneration, "identifierKind": &spec.IdentifierKind, "identifierID": &spec.IdentifierID, "identifierVersion": &spec.IdentifierVersion, "verificationVersion": &spec.VerificationVersion}
	for name, raw := range body {
		dst, ok := fields[name]
		if !ok || json.Unmarshal(raw, dst) != nil {
			return bad()
		}
	}
	client, err := identity.ParseCommandID(command)
	if err != nil {
		return bad()
	}
	ref, err := mfa.ParseAdminMFARecoveryIssueApprovalReference(approval)
	if err != nil {
		return bad()
	}
	if ref.ID() == spec.ResetCommandID {
		return bad()
	}
	return client, spec, ref, nil
}

func adminRecoveryIssueReceipt(s adminRecoveryIssueState, r identity.CommandResult) bool {
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: adminRecoveryIssueOperation, SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	b, spec := r.Binding, s.intent.Spec()
	if r.Validate() != nil || b.ValidateFor(op) != nil || r.Feature == nil || r.Feature.Operation != op || r.Cascade != nil || b.TenantID != spec.TenantID || b.UserID != spec.UserID || b.ActorID != spec.AdministratorID || b.ActorKind != authorization.SubjectUser || b.RecordID != string(spec.UserID) || b.CorrelationID != string(b.CommandID) || b.CommandID == s.approval.ID() || b.CommandID == spec.ResetCommandID {
		return false
	}
	return r.Outcome != identity.CommitOutcomeCommitted || r.Feature.BeforeVersion == spec.ResetFactorAuthorityVersion && r.Feature.AfterVersion == spec.ResetFactorAuthorityVersion
}

func adminRecoveryIssueObservation(s adminRecoveryIssueState, r identity.CommandResult, err error) map[string]any {
	out := map[string]any{"requestCommandID": s.clientCommand, "commitOutcome": "none"}
	if adminRecoveryIssueReceipt(s, r) {
		observation := enableObservation(mfa.EnableResult{CommandID: r.Binding.CommandID, Outcome: r.Outcome})
		for k, v := range observation {
			out[k] = v
		}
		return out
	}
	// Only the trusted native executor's typed ambiguity supplies an original
	// command when projection fails. It is not a fabricated committed receipt.
	var unknown identity.UnknownCommitError
	if errors.As(err, &unknown) {
		if _, parseErr := identity.ParseCommandID(string(unknown.CommandID)); parseErr == nil {
			out["commitOutcome"], out["commandID"] = "unknown", unknown.CommandID
		}
	}
	return out
}

func adminRecoveryIssueWriteFailure(w http.ResponseWriter, err error, out map[string]any) {
	if out == nil {
		out = map[string]any{"commitOutcome": "none"}
	}
	failure := enableFailure{status: 503, code: "unavailable"}
	var specific enableFailure
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	var busy identity.InProgressError
	switch {
	case errors.As(err, &specific):
		failure = specific
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput), errors.As(err, &invalid):
		failure = enableFailure{status: 400, code: "invalid_request"}
	case errors.As(err, &forbidden):
		failure = enableFailure{status: 403, code: "denied"}
	case errors.As(err, &conflict):
		failure = enableFailure{status: 409, code: "conflict"}
	case errors.As(err, &busy):
		failure = enableFailure{status: 409, code: "in_progress", retry: busy.RetryAfter}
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
