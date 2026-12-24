package mfahttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

const securityKeyVerifyOperation = "identity.mfa.security-key-register-verify"

// SecurityKeyVerifyConfig selects native cookie security-key registration
// verify, without registering a route. Borrowed owners must share native
// authority and honor bounded contexts. Rate is the shared verification
// budget; ChallengeLifetime is the registration ceremony's lifetime, 1s..15m.
// Origin is the exact HTTPS origin the ceremony was issued for. Now must be
// prompt and concurrency-safe; MaximumDuration is 1ms..30s.
type SecurityKeyVerifyConfig struct {
	Network           identityhttp.NetworkConfig
	Sessions          *session.SessionService
	Enrollment        mfa.SecurityKeyEnrollmentService
	Rate              *identityhttp.ChallengeVerificationRateLimiter
	Cookie            session.CookiePolicy
	Origin            identityhttp.Origin
	ChallengeLifetime time.Duration
	PolicyRevision    authorization.Revision
	Now               func() time.Time
	MaximumDuration   time.Duration
}

// Format prevents diagnostic traversal of borrowed owners and policy.
func (SecurityKeyVerifyConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.SecurityKeyVerifyConfig(redacted)")
}

// MarshalJSON denies implicit configuration export.
func (SecurityKeyVerifyConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text export.
func (SecurityKeyVerifyConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue returns only a fixed marker.
func (SecurityKeyVerifyConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.SecurityKeyVerifyConfig(redacted)")
}

type securityKeyVerifyState struct {
	facts      identityhttp.NetworkFacts
	bearer     bearerauth.BearerCredential
	credential session.Credential
	csrf       session.CSRFToken
	command    identity.CommandID
	ceremony   string
	response   []byte
	read       session.GetResult
	user       identity.UserID
}

func (securityKeyVerifyState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.securityKeyVerifyState(redacted)")
}
func (securityKeyVerifyState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyVerifyState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyVerifyState) LogValue() slog.Value {
	return slog.StringValue("mfahttp.securityKeyVerifyState(redacted)")
}

// NewSecurityKeyVerifyHandler owns POST /v1/mfa/security-key-register-verify.
// Closed JSON accepts commandID (the client's own verify command), ceremonyID
// (the options command) and response (the browser's registration JSON). The
// session cookie, Origin and X-CSRF-Token are required; Idempotency-Key,
// Authorization, query, trailers and alternate paths are rejected. A retry
// with the same commandID and request recovers metadata; a changed request
// under it is a conflict. Verify confirms the factor and issues no session.
func NewSecurityKeyVerifyHandler(c SecurityKeyVerifyConfig) (http.Handler, error) {
	return NewSecurityKeyVerifyHandlerWithMiddleware(c, nil)
}

// NewSecurityKeyVerifyHandlerWithMiddleware binds hooks to the actual decode,
// original session read, shared rate admission and native mutation phases.
func NewSecurityKeyVerifyHandlerWithMiddleware(c SecurityKeyVerifyConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || enableNil(c.Enrollment) || !c.Rate.Configured() || c.Now == nil || c.PolicyRevision == 0 || c.ChallengeLifetime < time.Second || c.ChallengeLifetime > 15*time.Minute || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[securityKeyVerifyState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (securityKeyVerifyState, error) {
			s := securityKeyVerifyState{}
			if r.URL.Path != "/v1/mfa/security-key-register-verify" || r.URL.EscapedPath() != r.URL.Path {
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
			var present bool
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
			if err != nil || len(body) != 3 {
				return s, identityhttp.ErrInvalidInput
			}
			var command, ceremony string
			if json.Unmarshal(body["commandID"], &command) != nil || json.Unmarshal(body["ceremonyID"], &ceremony) != nil {
				return s, identityhttp.ErrInvalidInput
			}
			id, err := identity.ParseCommandID(command)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := identity.ParseCommandID(ceremony); err != nil || ceremony == command {
				return s, identityhttp.ErrInvalidInput
			}
			response := body["response"]
			if len(response) < 2 || len(response) > 128<<10 || response[0] != '{' || !json.Valid(response) {
				return s, identityhttp.ErrInvalidInput
			}
			s.command, s.ceremony, s.response = id, ceremony, append([]byte(nil), response...)
			return s, nil
		},
		Authenticate: func(r *http.Request, s securityKeyVerifyState) (securityKeyVerifyState, error) {
			admission, err := c.Rate.AdmitIP(r.Context(), s.facts)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return s, enableFailure{status: 429, code: "rate_limited", retry: admission.RetryAfter}
			}
			if err != nil || !admission.Allowed {
				return s, identityhttp.ErrUnavailable
			}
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
		Admit: func(r *http.Request, s securityKeyVerifyState) error {
			out, err := c.Rate.AdmitChallenge(r.Context(), s.facts, identityhttp.ChallengeVerificationRateRequest{OperationID: securityKeyVerifyOperation, UserID: s.user, ChallengeID: s.ceremony, ChallengeLifetime: c.ChallengeLifetime})
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return enableFailure{status: 429, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || s.read.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s securityKeyVerifyState) {
			if s.read.ValidateAt(c.Now()) != nil || r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			caller := authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(s.user)}, Tenant: authorization.TenantID(s.facts.TenantID()), Action: securityKeyVerifyOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(s.user)}}}
			result, err := c.Enrollment.VerifyEnrollment(r.Context(), mfa.SecurityKeyVerifyRequest{TenantID: s.facts.TenantID(), CommandID: s.command, CeremonyID: s.ceremony, Response: s.response, Session: s.bearer, CSRFToken: s.csrf, Caller: caller, Origin: string(c.Origin), Network: s.facts.ClientIP().String()})
			securityKeyWriteOutcome(w, result.CommandID, result.Outcome, err, func(out map[string]any) {
				if result.CommandID != s.command || !enableText(result.FactorID, 1, 128) || result.Activated == result.Replayed {
					// The owner reported a commit this route cannot vouch for:
					// the outcome is unknown, so repeat the same request.
					adminMFAResetWriteFailure(w, enableFailure{status: http.StatusAccepted, code: "unknown"}, map[string]any{"commitOutcome": "unknown", "commandID": s.command})
					return
				}
				out["commitOutcome"], out["factorID"], out["activated"], out["replayed"] = "committed", result.FactorID, result.Activated, result.Replayed
				_ = json.NewEncoder(w).Encode(out)
			})
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}
