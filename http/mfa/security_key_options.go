package mfahttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

const securityKeyOptionsOperation = "identity.mfa.security-key-register-options"

// SecurityKeyOptionsConfig selects native cookie security-key enrollment
// options, without registering a route. Borrowed owners must share native
// authority and honor bounded contexts. Rate is shared across requests.
// Origin is the one exact HTTPS origin the WebAuthn ceremony is bound to.
// Now must be prompt and concurrency-safe; MaximumDuration is 1ms..30s.
type SecurityKeyOptionsConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Proofs          auth.ReauthenticationSource
	Enrollment      mfa.SecurityKeyEnrollmentService
	Rate            *identityhttp.KeyedSecretRateLimiter
	Cookie          session.CookiePolicy
	Origin          identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format prevents diagnostic traversal of borrowed owners and policy.
func (SecurityKeyOptionsConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.SecurityKeyOptionsConfig(redacted)")
}

// MarshalJSON denies implicit configuration export.
func (SecurityKeyOptionsConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text export.
func (SecurityKeyOptionsConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue returns only a fixed marker.
func (SecurityKeyOptionsConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.SecurityKeyOptionsConfig(redacted)")
}

type securityKeyOptionsState struct {
	facts      identityhttp.NetworkFacts
	bearer     bearerauth.BearerCredential
	credential session.Credential
	csrf       session.CSRFToken
	key        identity.IdempotencyKey
	proofID    auth.ProofID
	read       session.GetResult
	user       identity.UserID
}

func (securityKeyOptionsState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.securityKeyOptionsState(redacted)")
}
func (securityKeyOptionsState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyOptionsState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyOptionsState) LogValue() slog.Value {
	return slog.StringValue("mfahttp.securityKeyOptionsState(redacted)")
}

// NewSecurityKeyOptionsHandler owns POST /v1/mfa/security-key-register-options.
// Closed JSON accepts only proofID, a committed password verification for this
// action. Exactly one Idempotency-Key, session cookie, Origin and X-CSRF-Token
// are required. Authorization, query, trailers and alternate paths are
// rejected. Options create a pending security key, never an active factor or
// a session. Registration options are delivered only by the invocation that
// freshly committed them; a retry with the same key returns metadata only.
func NewSecurityKeyOptionsHandler(c SecurityKeyOptionsConfig) (http.Handler, error) {
	return NewSecurityKeyOptionsHandlerWithMiddleware(c, nil)
}

// NewSecurityKeyOptionsHandlerWithMiddleware binds hooks to the actual decode,
// original session read, shared rate admission and native mutation phases.
func NewSecurityKeyOptionsHandlerWithMiddleware(c SecurityKeyOptionsConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || enableNil(c.Proofs) || enableNil(c.Enrollment) || !c.Rate.Configured() || c.Now == nil || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	reject := func(w http.ResponseWriter, _ *http.Request, err error) {
		adminMFAResetWriteFailure(w, err, nil)
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[securityKeyOptionsState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (securityKeyOptionsState, error) {
			s := securityKeyOptionsState{}
			if r.URL.Path != "/v1/mfa/security-key-register-options" || r.URL.EscapedPath() != r.URL.Path {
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
			s.bearer, present, err = decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil || !present {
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
			if err != nil || len(body) != 1 {
				return s, identityhttp.ErrInvalidInput
			}
			var id string
			raw, ok := body["proofID"]
			if !ok || json.Unmarshal(raw, &id) != nil || !enableText(id, 22, 128) {
				return s, identityhttp.ErrInvalidInput
			}
			s.proofID = auth.ProofID(id)
			return s, nil
		},
		Authenticate: func(r *http.Request, s securityKeyOptionsState) (securityKeyOptionsState, error) {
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
			return s, nil
		},
		Admit: func(r *http.Request, s securityKeyOptionsState) error {
			out, err := c.Rate.Admit(r.Context(), s.facts, identityhttp.KeyedSecretRateRequest{OperationID: securityKeyOptionsOperation, UserID: s.user, IdempotencyKey: s.key})
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return enableFailure{status: 429, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || s.read.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s securityKeyOptionsState) {
			if s.read.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			record, err := c.Proofs.Reauthentication(r.Context(), s.proofID)
			if r.Context().Err() != nil || err != nil && !errors.Is(err, auth.ErrInvalidProof) {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if err != nil || record.Proof.Proof.ID != s.proofID || record.Proof.Proof.Tenant != string(s.facts.TenantID()) || record.Proof.Proof.Subject != string(s.user) {
				reject(w, r, enableFailure{status: 403, code: "denied"})
				return
			}
			if s.read.ValidateAt(c.Now()) != nil || r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			caller := authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(s.user)}, Tenant: authorization.TenantID(s.facts.TenantID()), Action: securityKeyOptionsOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(s.user)}}}
			result, err := c.Enrollment.BeginEnrollment(r.Context(), mfa.SecurityKeyOptionsRequest{TenantID: s.facts.TenantID(), IdempotencyKey: s.key, Session: s.bearer, Proof: record.Proof, CSRFToken: s.csrf, Caller: caller, Origin: string(c.Origin), Network: s.facts.ClientIP().String()})
			securityKeyOptionsWrite(w, r, c, s, result, err)
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}

// securityKeyOptionsWrite answers once the native owner was entered, by the
// shared security-key outcome convention.
func securityKeyOptionsWrite(w http.ResponseWriter, r *http.Request, c SecurityKeyOptionsConfig, s securityKeyOptionsState, result mfa.SecurityKeyOptionsResult, err error) {
	securityKeyWriteOutcome(w, result.CommandID, result.Outcome, err, func(out map[string]any) {
		securityKeyOptionsCommitted(w, r, c, s, result, out)
	})
}

// securityKeyWriteOutcome maps a native security-key result by the reset
// route's convention. A committed result reaches committed; a typed refusal
// keeps its class; in progress and unknown are 202 with the command locator
// (repeat the same request); a proven non-commit is 503 (start again).
func securityKeyWriteOutcome(w http.ResponseWriter, id identity.CommandID, outcome identity.CommitOutcome, err error, committed func(map[string]any)) {
	out := map[string]any{"commitOutcome": "unknown"}
	command := func(id identity.CommandID) {
		if _, parseErr := identity.ParseCommandID(string(id)); parseErr == nil {
			out["commandID"] = id
		}
	}
	command(id)
	var unknown identity.UnknownCommitError
	var busy identity.InProgressError
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var denied identity.ProofDeniedError
	var conflict identity.ConflictError
	var unavailable identity.UnavailableError
	var notCommitted identity.NotCommittedError
	switch {
	case err == nil && outcome == identity.CommitOutcomeCommitted:
		committed(out)
		return
	case errors.As(err, &busy):
		command(busy.CommandID)
		out["commitOutcome"] = "in_progress"
		adminMFAResetWriteFailure(w, enableFailure{status: http.StatusAccepted, code: "in_progress", retry: busy.RetryAfter}, out)
		return
	case err == nil && outcome == identity.CommitOutcomeInProgress:
		out["commitOutcome"] = "in_progress"
		adminMFAResetWriteFailure(w, enableFailure{status: http.StatusAccepted, code: "in_progress"}, out)
		return
	case errors.As(err, &unknown):
		command(unknown.CommandID)
	case errors.As(err, &invalid), errors.As(err, &forbidden), errors.As(err, &denied):
		out["commitOutcome"] = "none"
		if outcome == identity.CommitOutcomeNotCommitted {
			out["commitOutcome"] = "not_committed"
		}
		adminMFAResetWriteFailure(w, err, out)
		return
	case errors.As(err, &conflict):
		command(conflict.CommandID)
		out["commitOutcome"] = "conflict"
		adminMFAResetWriteFailure(w, err, out)
		return
	case outcome == identity.CommitOutcomeConflict:
		out["commitOutcome"] = "conflict"
		adminMFAResetWriteFailure(w, identity.ConflictError{}, out)
		return
	case outcome == identity.CommitOutcomeNotCommitted && (err == nil || errors.As(err, &unavailable) || errors.As(err, &notCommitted)):
		out["commitOutcome"] = "not_committed"
		adminMFAResetWriteFailure(w, enableFailure{status: http.StatusServiceUnavailable, code: "not_committed"}, out)
		return
	case err != nil && id == "" && errors.As(err, &unavailable):
		// The owner refused before admitting any command.
		out["commitOutcome"] = "none"
		adminMFAResetWriteFailure(w, err, out)
		return
	}
	adminMFAResetWriteFailure(w, enableFailure{status: http.StatusAccepted, code: "unknown"}, out)
}

// securityKeyOptionsUnavailable is the one terminal answer for a committed
// options command whose options cannot be delivered: the pending key exists
// but this response carries no challenge. The client starts again with a new
// Idempotency-Key and a new password verification; the stranded pending key
// expires at expiresAt.
var securityKeyOptionsUnavailable = enableFailure{status: http.StatusConflict, code: "options_unavailable"}

func securityKeyOptionsCommitted(w http.ResponseWriter, r *http.Request, c SecurityKeyOptionsConfig, s securityKeyOptionsState, result mfa.SecurityKeyOptionsResult, out map[string]any) {
	out["commitOutcome"] = "committed"
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || !enableText(result.FactorID, 1, 128) || result.ExpiresAt.IsZero() {
		adminMFAResetWriteFailure(w, securityKeyOptionsUnavailable, out)
		return
	}
	out["factorID"], out["expiresAt"], out["replayed"] = result.FactorID, result.ExpiresAt.UTC(), result.Replayed
	unavailable := func() {
		delete(out, "options")
		adminMFAResetWriteFailure(w, securityKeyOptionsUnavailable, out)
	}
	ceremony, has := result.Options.Ceremony()
	if result.Replayed {
		// A replay never redelivers options; one carrying them is inconsistent.
		if has {
			unavailable()
			return
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	intent := ceremony.Intent
	if !has || ceremony.ID != string(result.CommandID) || ceremony.ExpiresAt.IsZero() || intent.Kind != "create" || intent.Context.CommandID != result.CommandID || intent.Context.TenantID != s.facts.TenantID() || intent.Context.UserID != s.user || intent.Context.ActorID != identity.ActorID(s.user) || intent.Context.AnonymousFlowID != "" || intent.Origin != string(c.Origin) {
		unavailable()
		return
	}
	fresh := func() bool {
		now := c.Now()
		return now.Before(ceremony.ExpiresAt) && s.read.ValidateAt(now) == nil && r.Context().Err() == nil
	}
	var options []byte
	defer func() { clear(options) }()
	if !fresh() || result.Options.TransferJSON(r.Context(), func(_ context.Context, wire []byte) error {
		if len(wire) == 0 || len(wire) > 262144 || !json.Valid(wire) {
			return identityhttp.ErrUnavailable
		}
		options = slices.Clone(wire)
		return nil
	}) != nil {
		unavailable()
		return
	}
	out["options"] = json.RawMessage(options)
	data, err := json.Marshal(out)
	if err != nil || !fresh() {
		clear(data)
		unavailable()
		return
	}
	defer clear(data)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}
