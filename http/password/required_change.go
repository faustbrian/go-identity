package passwordhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	primitive "github.com/faustbrian/go-password/v2"
)

// RequiredPasswordChangeConfig explicitly selects the change-only alternative
// of POST /v1/password/change. Borrowed native/rate owners must outlive
// handlers and be concurrent-safe. There is no session, MFA or reset fallback.
// MaximumDuration is 1ms..30s; earlier caller deadlines always win.
type RequiredPasswordChangeConfig struct {
	Network         identityhttp.NetworkConfig
	Service         password.RequiredPasswordChangeService
	Rate            *identityhttp.KeyedSecretRateLimiter
	Origin          identityhttp.Origin
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	MaximumDuration time.Duration
}

func (RequiredPasswordChangeConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordhttp.RequiredPasswordChangeConfig(redacted)"))
}
func (RequiredPasswordChangeConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (RequiredPasswordChangeConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (RequiredPasswordChangeConfig) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.RequiredPasswordChangeConfig(redacted)")
}

// RequiredPasswordChangeResponse contains only original command metadata.
// Changed/version/authority fields require an error-free known commitment.
// Completion never delivers any credential or authenticates an ordinary session.
type RequiredPasswordChangeResponse struct {
	Changed              bool               `json:"changed"`
	CommandID            identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome        string             `json:"commitOutcome"`
	CredentialVersion    uint64             `json:"credentialVersion,omitempty"`
	AuthorityInvalidated bool               `json:"authorityInvalidated,omitempty"`
	Error                string             `json:"error,omitempty"`
}

type requiredChangeHTTPAttempt struct {
	request password.RequiredPasswordChangeRequest
	key     identity.IdempotencyKey
	facts   identityhttp.NetworkFacts
	out     RequiredPasswordChangeResponse
}
type requiredChangeHTTPKey struct{}

// NewRequiredPasswordChangeHandler requires closed JSON with only newPassword,
// exactly one X-Password-Change-Token, original __Host-identity_flow cookie and
// Idempotency-Key. Exact HTTPS tenant/Origin precede shared IP admission, then
// the sole native owner repeats proof/browser/generation/policy and counters.
// No submitted user/session/generation, bearer, MFA/CSRF token or query is used.
func NewRequiredPasswordChangeHandler(c RequiredPasswordChangeConfig) (http.Handler, error) {
	if nilOwner(c.Service) || !c.Rate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	caller := func(tenant identity.TenantID, correlation string) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, CorrelationID: correlation, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Action: "identity.password.change", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.change"}}}
	}
	if caller("configuration", "").Validate() != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	write := func(w http.ResponseWriter, status int, out RequiredPasswordChangeResponse) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		a := r.Context().Value(requiredChangeHTTPKey{}).(*requiredChangeHTTPAttempt)
		a.out.Changed, a.out.AuthorityInvalidated, a.out.CredentialVersion = false, false, 0
		f := failure{status: 503, code: "unavailable"}
		if errors.Is(err, identityhttp.ErrInvalidInput) {
			f = failure{status: 400, code: "invalid_request"}
		}
		var forbidden identity.ForbiddenError
		if errors.As(err, &forbidden) {
			f = failure{status: 403, code: "denied"}
		}
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			f = failure{status: 409, code: "conflict"}
		}
		var specific failure
		if errors.As(err, &specific) {
			f = specific
		}
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", fmt.Sprint(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second)))
		}
		a.out.Error = f.code
		write(w, f.status, a.out)
	}
	p, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[*requiredChangeHTTPAttempt]{MaximumDuration: c.MaximumDuration, Reject: reject,
		Decode: func(r *http.Request) (*requiredChangeHTTPAttempt, error) {
			a := r.Context().Value(requiredChangeHTTPKey{}).(*requiredChangeHTTPAttempt)
			if r.URL.Path != "/v1/password/change" || r.URL.EscapedPath() != r.URL.Path {
				return a, failure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return a, failure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return a, identityhttp.ErrInvalidInput
			}
			for name := range r.Header {
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "X-MFA-Token") {
					return a, identityhttp.ErrInvalidInput
				}
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return a, failure{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return a, failure{status: 403, code: "https_required"}
			}
			if _, err = origin.Check(r); err != nil {
				return a, failure{status: 403, code: "origin_denied"}
			}
			key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil || !present {
				return a, identityhttp.ErrInvalidInput
			}
			browser, present, err := decoder.CookieBearer(r, "__Host-identity_flow", identityhttp.HeaderRequired)
			if err != nil || !present {
				return a, identityhttp.ErrInvalidInput
			}
			wire, ok := requiredChangeProofHeader(r.Header)
			if !ok {
				return a, identityhttp.ErrInvalidInput
			}
			proof, err := capability.ParseProof(wire, capability.DefaultLimits())
			if err != nil {
				return a, identityhttp.ErrInvalidInput
			}
			a.request.Proof = proof
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil || len(body) != 1 {
				return a, identityhttp.ErrInvalidInput
			}
			var value string
			if raw, ok := body["newPassword"]; !ok || string(raw) == "null" || json.Unmarshal(raw, &value) != nil || len(value) == 0 || len(value) > 1<<20 {
				return a, identityhttp.ErrInvalidInput
			}
			raw := []byte(value)
			secret, err := primitive.NewSecret(raw)
			clear(raw)
			if err != nil {
				return a, identityhttp.ErrInvalidInput
			}
			correlation, err := identity.NewCommandID()
			if err != nil {
				secret.Destroy()
				return a, identityhttp.ErrUnavailable
			}
			a.request = password.RequiredPasswordChangeRequest{TenantID: facts.TenantID(), Password: secret, Proof: proof, Cookie: browser, Caller: caller(facts.TenantID(), string(correlation)), Origin: string(c.Origin), Network: facts.ClientIP().String()}
			a.key, a.facts = key, facts
			return a, nil
		},
		Authenticate: func(r *http.Request, a *requiredChangeHTTPAttempt) (*requiredChangeHTTPAttempt, error) {
			return a, signinRateError(c.Rate.AdmitRequiredPasswordChangeIP(r.Context(), a.facts))
		},
		// The native original Work owns authenticated capability admission.
		// This phase cannot manufacture a preliminary session or target user.
		Admit: func(r *http.Request, _ *requiredChangeHTTPAttempt) error { return r.Context().Err() },
		Handle: func(w http.ResponseWriter, r *http.Request, a *requiredChangeHTTPAttempt) {
			a.out.CommitOutcome = "unknown"
			out, err := c.Service.CompleteRequiredPasswordChange(r.Context(), a.request, a.key)
			if out.CommandID != "" {
				if _, invalid := identity.ParseCommandID(string(out.CommandID)); invalid != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
			}
			a.out.CommandID, a.out.CommitOutcome = out.CommandID, signinOutcome(out.Outcome)
			if err != nil || r.Context().Err() != nil {
				reject(w, r, err)
				return
			}
			if out.Outcome != identity.CommitOutcomeCommitted {
				f := failure{status: 503, code: "unavailable"}
				switch out.Outcome {
				case identity.CommitOutcomeConflict:
					f = failure{status: 409, code: "conflict"}
				case identity.CommitOutcomeInProgress:
					f = failure{status: 409, code: "in_progress"}
				case identity.CommitOutcomeNotCommitted:
					f = failure{status: 403, code: "denied"}
				case identity.CommitOutcomeInvalid, identity.CommitOutcomeCommitted, identity.CommitOutcomeUnknown:
					// Invalid and unknown outcomes stay unavailable; committed was handled above.
				}
				reject(w, r, f)
				return
			}
			if out.CredentialVersion < 2 || !out.AuthorityInvalidated {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if _, err := identity.ParseCommandID(string(out.CommandID)); err != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			a.out.Changed, a.out.CredentialVersion, a.out.AuthorityInvalidated = true, out.CredentialVersion, true
			write(w, 200, a.out)
		},
	})
	if err != nil {
		return nil, err
	}
	return &requiredChangeHTTPPipeline{pipeline: p}, nil
}

func requiredChangeProofHeader(h http.Header) (string, bool) {
	var wire string
	for name, values := range h {
		if !strings.EqualFold(name, "X-Password-Change-Token") {
			continue
		}
		if wire != "" || len(values) != 1 || len(values[0]) < 32 || len(values[0]) > 16384 || strings.ContainsAny(values[0], "\r\n") {
			return "", false
		}
		wire = values[0]
	}
	return wire, wire != ""
}

type requiredChangeHTTPPipeline struct{ pipeline http.Handler }

func (p *requiredChangeHTTPPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &requiredChangeHTTPPipeline{pipeline: h}, nil
}
func (p *requiredChangeHTTPPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := &requiredChangeHTTPAttempt{out: RequiredPasswordChangeResponse{CommitOutcome: "none"}}
	defer func() {
		a.request.Password.Destroy()
		//glippy:ignore context/no-background -- deferred custody erasure must survive request cancellation; this synchronous no-op performs no I/O.
		_ = a.request.Proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	}()
	r = r.WithContext(context.WithValue(r.Context(), requiredChangeHTTPKey{}, a))
	servePasswordPipelineWithCustody(w, r, p.pipeline, func() passwordResponseCustody { return passwordResponseCustody{} }, nil, nil)
}
