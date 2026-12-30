package otphttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// CheckCodeHeader carries the code for GET /v1/otp/check. A custom header
// forces a CORS preflight, so a cross-site page cannot send it as a simple
// request. The code is never read from the query string.
const CheckCodeHeader = "X-Identity-OTP-Code"

// CheckConfig explicitly selects the non-consuming original-flow OTP check.
// Service is the selected native check owner over the same Send workflow.
// Rate is the shared rate.verify owner; its trusted IP bucket precedes native
// work, and the native per-challenge check and attempt budgets bound guessing.
// Origin, when a browser sends one, must be the configured HTTPS origin.
// FlowCookie must be __Host-identity_flow. ActorID and positive PolicyRevision
// are trusted deployment policy. MaximumDuration is 1ms..30s.
type CheckConfig struct {
	Network         identityhttp.NetworkConfig
	Service         otp.CheckService
	Rate            *identityhttp.ChallengeVerificationRateLimiter
	Origin          identityhttp.Origin
	FlowCookie      session.CookiePolicy
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	MaximumDuration time.Duration
}

// CheckResponse reports whether the code is currently correct. It is no-store
// and carries no code, destination, session or recovery authority. Every call
// that reaches the native owner charges one counted attempt and one check,
// whether the code is right or wrong; a valid check consumes nothing else.
type CheckResponse struct {
	Valid         bool   `json:"valid"`
	CommitOutcome string `json:"commitOutcome"`
	Error         string `json:"error,omitempty"`
}

type checkState struct {
	facts   identityhttp.NetworkFacts
	request otp.CheckRequest
}

// NewCheckHandler constructs GET /v1/otp/check. The query must hold exactly
// flowID and sendCommandID; any other key, including code, is refused with 400
// before rate admission or native work. The code is required in
// CheckCodeHeader. Exactly one original flow cookie is required; a body,
// Authorization, Idempotency-Key and trailers are refused. A request without
// the header, such as a cross-site simple request, charges nothing.
//
// Outcomes deliberately differ from the consuming routes' 202 contract,
// which answers an unknown or in-progress command with 202 and its
// commandID so the client recovers that command. A check has no command of
// its own (it takes no Idempotency-Key) and no recovery route: v1 defines
// identity.otp.check as a read that validates without consuming
// (API_OPERATIONS.md, identity.otp.check). So a 202 could name nothing to
// recover. A possibly committed check answers 503 with commitOutcome
// "unknown", a concurrent check of the same challenge answers 409
// "in_progress" with Retry-After when the owner knows the wait, and the
// client simply checks again, which charges one more attempt like any check.
func NewCheckHandler(c CheckConfig) (http.Handler, error) {
	return newCheckHandler(c, nil)
}

func newCheckHandler(c CheckConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if nilOwner(c.Service) || !c.Rate.Configured() || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	flowCookie, err := c.FlowCookie.DeletionAttributes()
	if err != nil || flowCookie.Name != "__Host-identity_flow" {
		return nil, identityhttp.ErrInvalidInput
	}
	const action = authorization.Action("identity.otp.check")
	caller := func(tenant identity.TenantID) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Tenant: authorization.TenantID(tenant), Action: action, Resource: authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(action)}}}
	}
	if caller("configuration").Validate() != nil || !validActorID(c.ActorID) {
		return nil, identityhttp.ErrInvalidInput
	}
	write := func(w http.ResponseWriter, status int, out CheckResponse) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}
	reject := func(w http.ResponseWriter, _ *http.Request, err error) {
		f := signinFailure{status: 503, code: "unavailable"}
		if errors.Is(err, identityhttp.ErrInvalidInput) {
			f = signinFailure{status: 400, code: "invalid_request"}
		}
		var specific signinFailure
		if errors.As(err, &specific) {
			f = specific
		}
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodGet)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		write(w, f.status, CheckResponse{CommitOutcome: "none", Error: f.code})
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[checkState]{
		MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (s checkState, err error) {
			if r.URL.Path != "/v1/otp/check" || r.URL.EscapedPath() != r.URL.Path {
				return s, signinFailure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodGet {
				return s, signinFailure{status: 405, code: "method_not_allowed"}
			}
			query, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || len(query) != 2 || len(query["flowID"]) != 1 || len(query["sendCommandID"]) != 1 || r.URL.ForceQuery || len(r.Trailer) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, signinFailure{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			if len(r.Header.Values("Origin")) != 0 {
				if _, err := origin.Check(r); err != nil {
					return s, signinFailure{status: 403, code: "origin_denied"}
				}
			}
			codes := r.Header.Values(CheckCodeHeader)
			if len(codes) != 1 || len(codes[0]) == 0 || len(codes[0]) > 128 {
				return s, identityhttp.ErrInvalidInput
			}
			bearer, present, err := decoder.CookieBearer(r, flowCookie.Name, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			id, err := identity.ParsePreAuthTransactionID(query.Get("flowID"))
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			command, err := identity.ParseCommandID(query.Get("sendCommandID"))
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			flow, err := otp.NewPreAuthSendFlow(id, bearer)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			code, err := auth.NewOneTimeCode(codes[0])
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			tenant := requestTenant(facts)
			s.request = otp.CheckRequest{TenantID: tenant, Caller: caller(tenant), Flow: flow, SendCommandID: command, Code: code}
			if s.request.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts = facts
			return s, nil
		},
		Authenticate: func(r *http.Request, s checkState) (checkState, error) {
			// The trusted IP bucket precedes any native read or comparison.
			return s, signinRateError(c.Rate.AdmitIP(r.Context(), s.facts))
		},
		// The native owner meters the challenge itself: one counted attempt and
		// one check per call, under its configured check and attempt caps.
		Admit: func(*http.Request, checkState) error { return nil },
		Handle: func(w http.ResponseWriter, r *http.Request, s checkState) {
			result, err := c.Service.Check(r.Context(), s.request)
			// The check request carries no command of its own and the route
			// has no recovery, so no owner-reported command is ever named; a
			// well-formed one only lets a not-committed result count as a
			// definite denial.
			_, malformed := identity.ParseCommandID(string(result.CommandID))
			out := CheckResponse{CommitOutcome: "unknown"}
			if malformed == nil {
				out.CommitOutcome = outcome(result.Outcome)
			}
			switch {
			case r.Context().Err() != nil:
				out.Error = "unavailable"
				write(w, 503, out)
			case result.Outcome == identity.CommitOutcomeInProgress:
				if result.RetryAfter > 0 {
					w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(result.RetryAfter, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
				}
				out.Error = "in_progress"
				write(w, 409, out)
			case err == nil && result.Outcome == identity.CommitOutcomeCommitted && result.Valid:
				out.Valid, out.CommitOutcome = true, "committed"
				write(w, 200, out)
			case result.Outcome == identity.CommitOutcomeNotCommitted && malformed == nil:
				// A counted wrong, exhausted or expired code: a definite denial.
				out.Error = "invalid_code"
				write(w, 403, out)
			default:
				out.CommitOutcome, out.Error = "none", "unavailable"
				// A committed or unknown outcome that did not end as a valid
				// check may have committed: it reports unknown, never none.
				if result.Outcome == identity.CommitOutcomeUnknown || result.Outcome == identity.CommitOutcomeCommitted {
					out.CommitOutcome = "unknown"
				}
				write(w, 503, out)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	return &checkPipeline{pipeline: pipeline}, nil
}

type checkPipeline struct{ pipeline http.Handler }

func (p *checkPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.pipeline.ServeHTTP(w, r) }

func (p *checkPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &checkPipeline{pipeline: h}, nil
}

// NewCheckFeature selects only GET /v1/otp/check and its wire description.
// Omit it to expose neither route nor metadata.
func NewCheckFeature(c CheckConfig) (identityhttp.Feature, error) {
	h, err := newCheckHandler(c, nil)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/otp", OperationID: "identity.otp.check", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 4096})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = checkWire()
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/otp", Operations: []identityhttp.OperationDescriptor{op}})
}

func checkWire() *identityhttp.WireOperation {
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	outcomes := map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}
	success := object([]string{"valid", "commitOutcome"}, map[string]any{"valid": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}})
	failure := object([]string{"valid", "commitOutcome", "error"}, map[string]any{"valid": map[string]any{"const": false}, "commitOutcome": outcomes, "error": map[string]any{"type": "string", "enum": []string{"invalid_request", "invalid_code", "not_found", "method_not_allowed", "misdirected_request", "origin_denied", "in_progress", "rate_limited", "unavailable"}}})
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store result; never a code, destination, session or recovery authority.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	query := func(name string) any {
		return map[string]any{"name": name, "in": "query", "required": true, "schema": id}
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": "identity.otp.check",
		"description": "Non-consuming check of an original-flow OTP. The code travels only in the " + CheckCodeHeader + " header, which forces a CORS preflight; a code in the query is refused. The query holds exactly flowID and sendCommandID. Original __Host-identity_flow cookie required; an Origin, when sent, must be the configured origin. Each call that reaches the native owner charges one attempt and one check, right or wrong. No session, cookie, command or recovery is returned: a possibly committed check answers 503 with commitOutcome unknown and a concurrent check 409 in_progress, and the client checks again rather than recovering a command, unlike the consuming routes' 202 contract.",
		"security":    []any{map[string]any{"IdentityOTPOriginalFlow": []any{}}},
		"parameters": []any{query("flowID"), query("sendCommandID"),
			map[string]any{"name": CheckCodeHeader, "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[!-~]{4,128}$", "writeOnly": true}}},
		"responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-identity_flow", "description": "Original pre-auth flow possession; never issued or refreshed here."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "IdentityOTPOriginalFlow", Definition: scheme}}}
}

// Format redacts runtime composition.
func (CheckConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "otphttp.CheckConfig(redacted)")
}

// MarshalJSON denies implicit runtime configuration export.
func (CheckConfig) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

func (checkState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "otphttp.checkState(redacted)")
}
