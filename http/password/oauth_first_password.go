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
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// OAuthFirstPasswordScopedProofSource reads original signed metadata under
// the subject and session observed by the primary session reader. A lookup
// does not authorize or consume the proof.
type OAuthFirstPasswordScopedProofSource interface {
	LookupFirstPasswordReauthentication(context.Context, identity.TenantID, identity.UserID, string, auth.ProofID) (auth.SignedReauthenticationRecord, error)
}

// OAuthFirstPasswordConfig explicitly selects the original single-factor OAuth
// browser profile. Sessions, the selected proof source and Service must use
// the same native primary authority. Select exactly one of ScopedProofs and
// Proofs. Prefer ScopedProofs for native composition. The Service independently
// authenticates its signature, original source, current authority, origin/CSRF,
// freshness and one-use record, enforcing HIBP before atomic password creation.
// Cookie and Origin are explicit trusted startup policy, never request-selected.
// Owners, shared Rate and prompt concurrent-safe Now are borrowed and must
// outlive calls. MaximumDuration is 1ms..30s and never extends inbound deadlines.
type OAuthFirstPasswordConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Proofs          auth.ReauthenticationSource
	ScopedProofs    OAuthFirstPasswordScopedProofSource
	Service         password.KeyedOAuthFirstPasswordService
	Rate            *identityhttp.KeyedSecretRateLimiter
	Cookie          session.CookiePolicy
	Origin          identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format withholds borrowed owners and deployment inputs.
func (OAuthFirstPasswordConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordhttp.OAuthFirstPasswordConfig(redacted)")
}

// MarshalJSON denies incidental runtime composition export.
func (OAuthFirstPasswordConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText denies incidental text and map-key export.
func (OAuthFirstPasswordConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// LogValue redacts borrowed owners and deployment inputs.
func (OAuthFirstPasswordConfig) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.OAuthFirstPasswordConfig(redacted)")
}

// OAuthFirstPasswordState borrows immutable request-local original custody for
// synchronous typed hooks, not reusable authority. It must not outlive a request.
// Hooks cannot replace original input, renew evidence or supply an actor.
type OAuthFirstPasswordState struct {
	facts      identityhttp.NetworkFacts
	bearer     bearer.BearerCredential
	csrf       session.CSRFToken
	credential session.Credential
	key        identity.IdempotencyKey
	proofID    auth.ProofID
	origin     string
	read       session.GetResult
	user       identity.UserID
	attempt    *firstPasswordAttempt
}

// Principal returns detached preliminary subject metadata, not permission.
func (s OAuthFirstPasswordState) Principal() (identity.TenantID, identity.UserID, bool) {
	return s.facts.TenantID(), s.user, s.user != ""
}

// Attempt returns detached original observations, not proof of HTTP delivery.
// True means the native owner was invoked, never presumed commitment or recovery.
func (s OAuthFirstPasswordState) Attempt() (FirstPasswordResponse, bool) {
	if s.attempt == nil {
		return FirstPasswordResponse{CommitOutcome: "none"}, false
	}
	return s.attempt.out, s.attempt.attempted
}

// Format withholds source possession, proof and password custody.
func (OAuthFirstPasswordState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordhttp.OAuthFirstPasswordState(redacted)")
}

// MarshalJSON denies incidental request-state export.
func (OAuthFirstPasswordState) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText denies incidental text and map-key export.
func (OAuthFirstPasswordState) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// LogValue redacts original source and request inputs.
func (OAuthFirstPasswordState) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.OAuthFirstPasswordState(redacted)")
}

// NewOAuthFirstPasswordHandler constructs only POST /v1/password/set without
// mounting or changing canonical metadata. Closed bounded JSON requires exactly
// proofID and newPassword. Only the original opaque proof handle is accepted,
// never a signed proof, subject, tenant, policy, password reference or actor.
// Exactly one original Idempotency-Key, configured cookie and synchronizer are
// required with exact Origin. Authorization, query and trailer alternatives deny.
// All paths destroy the owned password and emit metadata-only
// FirstPasswordResponse, never cookies, credentials or separate recovery claims.
func NewOAuthFirstPasswordHandler(c OAuthFirstPasswordConfig) (http.Handler, error) {
	return NewOAuthFirstPasswordHandlerWithMiddleware(c, nil)
}

// NewOAuthFirstPasswordHandlerWithMiddleware binds strict input acquisition,
// original primary session observation, atomic rate admission and one native
// call. Original validity is rechecked after hooks, rate and lookup without
// refreshing it. There is no automatic retry, recovery, issuance or fallback.
func NewOAuthFirstPasswordHandlerWithMiddleware(c OAuthFirstPasswordConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	legacyProof, scopedProof := !nilOwner(c.Proofs), !nilOwner(c.ScopedProofs)
	if !c.Sessions.Configured() || legacyProof == scopedProof || nilOwner(c.Service) || !c.Rate.Configured() || c.PolicyRevision == 0 || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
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
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[OAuthFirstPasswordState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (OAuthFirstPasswordState, error) {
			s := OAuthFirstPasswordState{attempt: firstPasswordAttemptFor(r)}
			var err error
			if r.URL.Path != "/v1/password/set" || r.URL.EscapedPath() != r.URL.Path {
				return s, failure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, failure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant {
				return s, failure{status: 421, code: "misdirected_request"}
			}
			if s.facts.Scheme() != "https" {
				return s, failure{status: 403, code: "https_required"}
			}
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
			origin, err := origins.Check(r)
			if err != nil {
				return s, failure{status: 403, code: "origin_or_csrf_denied"}
			}
			s.origin = string(origin)
			s.csrf, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, failure{status: 403, code: "origin_or_csrf_denied"}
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
			if err != nil || len(body) != 2 {
				return s, identityhttp.ErrInvalidInput
			}
			var id, value string
			for name, dst := range map[string]*string{"proofID": &id, "newPassword": &value} {
				raw, ok := body[name]
				if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			if !visible(id, 22, 128) || len(value) == 0 || len(value) > 1<<20 {
				return s, identityhttp.ErrInvalidInput
			}
			s.proofID = auth.ProofID(id)
			raw := []byte(value)
			s.attempt.secret, err = primitive.NewSecret(raw)
			clear(raw)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s OAuthFirstPasswordState) (OAuthFirstPasswordState, error) {
			var err error
			s.read, err = c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: s.credential})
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
			if b.Authentication.Kind != session.AuthenticationVerified || b.Authentication.Proof.Method != "oauth" || b.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || s.read.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
				return s, failure{status: 403, code: "denied"}
			}
			s.user = b.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s OAuthFirstPasswordState) error {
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
		Handle: func(w http.ResponseWriter, r *http.Request, s OAuthFirstPasswordState) {
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if stale := sessionFailure(s.read, c.Now()); stale != nil {
				reject(w, r, stale)
				return
			}
			b, err := s.read.Session.Bindings()
			if err != nil {
				reject(w, r, failure{status: 403, code: "denied"})
				return
			}
			var record auth.SignedReauthenticationRecord
			if scopedProof {
				record, err = c.ScopedProofs.LookupFirstPasswordReauthentication(r.Context(), s.facts.TenantID(), s.user, b.SessionID, s.proofID)
			} else {
				record, err = c.Proofs.Reauthentication(r.Context(), s.proofID)
			}
			if r.Context().Err() != nil || err != nil && !errors.Is(err, auth.ErrInvalidProof) {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if err != nil {
				reject(w, r, failure{status: 403, code: "denied"})
				return
			}
			proof := record.Proof
			if proof.Proof.ID != s.proofID || proof.Proof.Tenant != string(s.facts.TenantID()) || proof.Proof.Subject != string(s.user) {
				reject(w, r, failure{status: 403, code: "denied"})
				return
			}
			if proof.SessionID != b.SessionID || proof.SessionVersion != b.Version || proof.Action != "identity.password.set" || proof.Proof.Method != "oauth" {
				reject(w, r, failure{status: 403, code: "denied"})
				return
			}
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if stale := sessionFailure(s.read, c.Now()); stale != nil {
				reject(w, r, stale)
				return
			}
			caller := authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(s.facts.TenantID()), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(s.user)}, Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(s.user)}}}
			request := password.KeyedOAuthFirstPasswordRequest{TenantID: s.facts.TenantID(), UserID: s.user, Session: s.bearer, CSRFToken: s.csrf, Proof: proof, Password: s.attempt.secret, Caller: caller, Origin: s.origin, Network: s.facts.ClientIP().String(), IdempotencyKey: s.key}
			s.attempt.attempted = true
			result, err := c.Service.Set(r.Context(), request)
			if !projectFirstPasswordResult(s.attempt, password.KeyedFirstPasswordResult(result)) {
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
