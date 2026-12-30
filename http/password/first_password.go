package passwordhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// FirstPasswordConfig explicitly selects the original Email OTP bearer-only
// first-password profile. Sessions must read the same native primary authority
// used by Service. Its observation supplies preliminary source metadata only;
// Service independently authenticates the original bearer, authorizes the
// action, enforces HIBP/password policy and consumes the original step-up OTP
// atomically with creation. No cookie, generic proof or OAuth profile is selected.
// Owners and prompt concurrent-safe Now are borrowed and must outlive requests.
// Rate is the shared native atomic rate.secret owner, never a per-request copy.
// MaximumDuration is 1ms..30s and never extends an inbound deadline.
type FirstPasswordConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Service         password.KeyedFirstPasswordService
	Rate            *identityhttp.KeyedSecretRateLimiter
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format withholds borrowed runtime composition for every diagnostic verb.
func (FirstPasswordConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordhttp.FirstPasswordConfig(redacted)")
}

// MarshalJSON denies incidental runtime composition export.
func (FirstPasswordConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText denies incidental text and map-key export.
func (FirstPasswordConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// LogValue redacts borrowed owners and deployment inputs.
func (FirstPasswordConfig) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.FirstPasswordConfig(redacted)")
}

// FirstPasswordResponse is original secret-free command metadata. Set and
// CredentialVersion=1 require error-free known commitment. Outcome none is not
// proof of rollback; a CommandID supplies correlation, not recovery permission.
// First-password creation does not revoke or replace the original session, and
// no session-revocation result, bearer, code or password is fabricated here.
type FirstPasswordResponse struct {
	Set               bool               `json:"set"`
	CommandID         identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome     string             `json:"commitOutcome"`
	CredentialVersion uint64             `json:"credentialVersion,omitempty"`
	Error             string             `json:"error,omitempty"`
}

type firstPasswordAttempt struct {
	secret    primitive.Secret
	out       FirstPasswordResponse
	attempted bool
}
type firstPasswordKey struct{}

// FirstPasswordState retains private immutable request-local source custody for
// synchronous trusted hooks. It grants no reusable authority and must not be
// retained beyond the request. Hooks cannot replace the original borrowed input.
type FirstPasswordState struct {
	facts   identityhttp.NetworkFacts
	bearer  bearerauth.BearerCredential
	key     identity.IdempotencyKey
	send    identity.CommandID
	code    auth.OneTimeCode
	read    session.GetResult
	user    identity.UserID
	flow    otp.SendFlow
	attempt *firstPasswordAttempt
}

// Principal returns detached preliminary subject metadata, not permission.
func (s FirstPasswordState) Principal() (identity.TenantID, identity.UserID, bool) {
	return s.facts.TenantID(), s.user, s.user != ""
}

// Attempt returns detached original observations. True means invocation, not
// commitment, password delivery or permission to replace a logical submission.
func (s FirstPasswordState) Attempt() (FirstPasswordResponse, bool) {
	if s.attempt == nil {
		return FirstPasswordResponse{CommitOutcome: "none"}, false
	}
	return s.attempt.out, s.attempt.attempted
}

// Format withholds source possession and password/code custody.
func (FirstPasswordState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordhttp.FirstPasswordState(redacted)")
}

// MarshalJSON denies incidental request-state export.
func (FirstPasswordState) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText denies incidental text and map-key export.
func (FirstPasswordState) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// LogValue redacts original source and request inputs.
func (FirstPasswordState) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.FirstPasswordState(redacted)")
}

// NewFirstPasswordHandler constructs only POST /v1/password/set for the selected
// original Email OTP profile, without mounting or changing canonical metadata.
// Closed bounded JSON requires exactly sendCommandID, code and newPassword;
// exactly one Idempotency-Key supplies the unchanged native request key. Tenant,
// user, session and caller are derived from trusted network and primary source
// custody, never the body. Authorization is the sole bearer source: ambient
// cookies are ignored, X-CSRF-Token and query/trailer alternatives deny.
// All paths destroy the owned password. No credentials or cookies are returned.
func NewFirstPasswordHandler(c FirstPasswordConfig) (http.Handler, error) {
	return NewFirstPasswordHandlerWithMiddleware(c, nil)
}

// NewFirstPasswordHandlerWithMiddleware binds strict input acquisition, one
// native session observation, atomic rate admission and one portable owner call.
// Original observation validity is never refreshed through hooks or rate work.
// Middleware cannot replace input, repeat stages or emit credentials. There is
// no automatic retry, recovery invocation, private workflow or fallback source.
func NewFirstPasswordHandlerWithMiddleware(c FirstPasswordConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || nilOwner(c.Service) || !c.Rate.Configured() || c.PolicyRevision == 0 || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		f := failure{status: 503, code: "unavailable"}
		if errors.Is(err, identityhttp.ErrInvalidInput) {
			f = failure{status: 400, code: "invalid_request"}
		}
		var specific failure
		if errors.As(err, &specific) {
			f = specific
		}
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		a := firstPasswordAttemptFor(r)
		a.out.Set, a.out.CredentialVersion, a.out.Error = false, 0, f.code
		writeFirstPasswordResponse(w, f.status, a.out)
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[FirstPasswordState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (FirstPasswordState, error) {
			s := FirstPasswordState{attempt: firstPasswordAttemptFor(r)}
			if r.URL.Path != "/v1/password/set" || r.URL.EscapedPath() != r.URL.Path {
				return s, failure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, failure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			for name := range r.Header {
				if strings.EqualFold(name, "X-CSRF-Token") {
					return s, identityhttp.ErrInvalidInput
				}
			}
			key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			s.key = key
			s.bearer, present, err = decoder.Bearer(r, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := session.ParseToken(s.bearer.Token()); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant {
				return s, failure{status: 421, code: "misdirected_request"}
			}
			if s.facts.Scheme() != "https" {
				return s, failure{status: 403, code: "https_required"}
			}
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil || len(body) != 3 {
				return s, identityhttp.ErrInvalidInput
			}
			var send, code, value string
			for name, dst := range map[string]*string{"sendCommandID": &send, "code": &code, "newPassword": &value} {
				raw, ok := body[name]
				if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			s.send, err = identity.ParseCommandID(send)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.code, err = auth.NewOneTimeCode(code)
			if err != nil || len(value) == 0 || len(value) > 1<<20 {
				return s, identityhttp.ErrInvalidInput
			}
			raw := []byte(value)
			s.attempt.secret, err = primitive.NewSecret(raw)
			clear(raw)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s FirstPasswordState) (FirstPasswordState, error) {
			token, err := session.ParseToken(s.bearer.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			credential, err := session.NewCredential(session.CredentialBearer, token)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.read, err = c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !s.read.Authenticated {
				return s, failure{status: 401, code: "denied"}
			}
			if stale := sessionFailure(s.read, c.Now()); stale != nil {
				return s, stale
			}
			b, err := s.read.Session.Bindings()
			if err != nil || b.TenantID != s.facts.TenantID() {
				return s, identityhttp.ErrUnavailable
			}
			// Match otp.NewOTPFirstPasswordAuthorization's selected source arm.
			// Historical login-code expiry is not a new session validity lease.
			p, err := s.read.Session.OTPAuthentication().Bindings()
			if err != nil || b.Authentication.Kind != session.AuthenticationOTP || p.IdentifierKind != identity.IdentifierEmail || s.read.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
				return s, failure{status: 403, code: "denied"}
			}
			s.user = b.UserID
			s.flow, err = otp.NewSessionSendFlow(b.SessionID, s.bearer)
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			return s, nil
		},
		Admit: func(r *http.Request, s FirstPasswordState) error {
			if stale := sessionFailure(s.read, c.Now()); stale != nil {
				return stale
			}
			out, err := c.Rate.Admit(r.Context(), s.facts, identityhttp.KeyedSecretRateRequest{OperationID: "identity.password.set", UserID: s.user, IdempotencyKey: s.key})
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return failure{status: 429, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed {
				return identityhttp.ErrUnavailable
			}
			if stale := sessionFailure(s.read, c.Now()); stale != nil {
				return stale
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s FirstPasswordState) {
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if stale := sessionFailure(s.read, c.Now()); stale != nil {
				reject(w, r, stale)
				return
			}
			caller := authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(s.facts.TenantID()), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(s.user)}, Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(s.user)}}}
			request := password.KeyedFirstPasswordRequest{TenantID: s.facts.TenantID(), UserID: s.user, SendCommandID: s.send, Flow: s.flow, Code: s.code, Password: s.attempt.secret, Caller: caller, Network: s.facts.ClientIP().String(), IdempotencyKey: s.key}
			s.attempt.attempted = true
			// From here the owner may commit, so an answer without a validated
			// projection reports "unknown", never "none".
			s.attempt.out.CommitOutcome = "unknown"
			result, err := c.Service.SetFirstPassword(r.Context(), request)
			if !projectFirstPasswordResult(s.attempt, result) {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if err != nil || r.Context().Err() != nil {
				f := failure{status: 503, code: "unavailable"}
				if r.Context().Err() == nil {
					var denied identity.ForbiddenError
					var proofDenied identity.ProofDeniedError
					var conflict identity.ConflictError
					var busy identity.InProgressError
					switch {
					case (errors.As(err, &denied) || errors.As(err, &proofDenied)) && result.Outcome != identity.CommitOutcomeCommitted && sessionExpired(s.read, c.Now()):
						// The owner denies a session that expired during the
						// attempt; report it as expired, like Authenticate.
						f = expiredSession
					case errors.As(err, &denied), errors.As(err, &proofDenied):
						f = failure{status: 403, code: "denied"}
					case errors.As(err, &conflict):
						f = failure{status: 409, code: "conflict"}
					case errors.As(err, &busy):
						f = failure{status: 409, code: "in_progress", retry: busy.RetryAfter}
					}
				}
				reject(w, r, f)
				return
			}
			if result.Outcome != identity.CommitOutcomeCommitted || result.CredentialVersion != 1 {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			s.attempt.out.Set, s.attempt.out.CredentialVersion = true, 1
			writeFirstPasswordResponse(w, http.StatusOK, s.attempt.out)
		},
	})
	if err != nil {
		return nil, err
	}
	return &firstPasswordPipeline{pipeline: pipeline}, nil
}

func firstPasswordAttemptFor(r *http.Request) *firstPasswordAttempt {
	if r != nil {
		if a, ok := r.Context().Value(firstPasswordKey{}).(*firstPasswordAttempt); ok {
			return a
		}
	}
	return &firstPasswordAttempt{out: FirstPasswordResponse{CommitOutcome: "none"}}
}

func projectFirstPasswordResult(a *firstPasswordAttempt, r password.KeyedFirstPasswordResult) bool {
	name := "none"
	switch r.Outcome {
	case identity.CommitOutcomeInvalid:
	case identity.CommitOutcomeNotCommitted:
		name = "not_committed"
	case identity.CommitOutcomeCommitted:
		name = "committed"
	case identity.CommitOutcomeUnknown:
		name = "unknown"
	case identity.CommitOutcomeConflict:
		name = "conflict"
	case identity.CommitOutcomeInProgress:
		name = "in_progress"
	default:
		return false
	}
	// Prepared-key conflicts can precede command creation; do not invent one.
	// Invalid naming a command is malformed: Invalid is only the owner's
	// answer before anything was journaled.
	requiresCommand := r.Outcome != identity.CommitOutcomeInvalid && r.Outcome != identity.CommitOutcomeConflict
	if r.CommandID != "" {
		if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil || r.Outcome == identity.CommitOutcomeInvalid {
			return false
		}
	} else if requiresCommand {
		return false
	}
	a.out.CommandID, a.out.CommitOutcome = r.CommandID, name
	return true
}

func writeFirstPasswordResponse(w http.ResponseWriter, status int, out FirstPasswordResponse) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

type firstPasswordPipeline struct{ pipeline http.Handler }

func (p *firstPasswordPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &firstPasswordPipeline{pipeline: h}, nil
}

func (p *firstPasswordPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := &firstPasswordAttempt{out: FirstPasswordResponse{CommitOutcome: "none"}}
	defer func() { a.secret.Destroy() }()
	r = r.WithContext(context.WithValue(r.Context(), firstPasswordKey{}, a))
	servePasswordPipeline(w, r, p.pipeline)
}
