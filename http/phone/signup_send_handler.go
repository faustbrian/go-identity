package phonehttp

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
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
	"github.com/felixge/httpsnoop"
)

// The private selection creates no route, proof or browser custody. Service is
// the configured native signup Send owner, including original pre-auth/number
// authentication, durable idempotency and neutral issuance/suppression. Owners
// and the prompt clock remain borrowed; number/device/network policy is frozen
// at construction. No account lookup or native operation runs during construction.
type signupSendHandlerConfig struct {
	signupVerifyDecodeConfig
	Service         otp.Service
	NumberPolicy    *phone.NumberPolicy
	DeliveryRate    *identityhttp.AuthRateLimiter
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	MaximumDuration time.Duration
}

func (signupSendHandlerConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.signupSendHandlerConfig(redacted)")
}
func (signupSendHandlerConfig) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (signupSendHandlerConfig) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// Native Send intentionally exposes no issuance or suppression distinction.
// Committed acceptance is not availability, delivery or session authentication.
type signupSendResponse struct {
	Accepted      bool               `json:"accepted"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome string             `json:"commitOutcome"`
	Error         string             `json:"error,omitempty"`
}

type signupSendAttemptKey struct{}
type signupSendState struct {
	facts   identityhttp.NetworkFacts
	request otp.SendRequest
	device  session.BrowserDevice
	raw     string
	out     *signupSendResponse
}

func (signupSendState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.signupSendState(redacted)")
}
func (signupSendState) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }
func (signupSendState) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

func newSignupSendHandler(c signupSendHandlerConfig) (http.Handler, error) {
	if nilOwner(c.Service) || c.NumberPolicy == nil || c.NumberPolicy.Profile() != phone.CurrentNumberProfile() || !c.DeliveryRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	decoder, err := newSignupVerifyDecoder(c.signupVerifyDecodeConfig)
	if err != nil {
		return nil, err
	}
	numbers := *c.NumberPolicy
	caller := func(tenant identity.TenantID) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{
			Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)},
			Action: "identity.phone.send-verification", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.send-verification"},
		}}
	}
	if caller("configuration").Validate() != nil {
		return nil, identityhttp.ErrInvalidInput
	}

	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		out := signupSendResponseFor(r)
		out.Accepted = false
		denial := failure{503, "unavailable", 0}
		var invalidJSON identityhttp.DecodeError
		if errors.Is(err, identityhttp.ErrInvalidInput) || errors.As(err, &invalidJSON) {
			denial = failure{400, "invalid_request", 0}
		}
		var specific failure
		if errors.As(err, &specific) {
			denial = specific
		}
		if denial.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if denial.retry > 0 {
			retry := (min(max(denial.retry, time.Second), time.Hour) + time.Second - 1) / time.Second
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry), 10))
		}
		writeSignupSendResponse(w, out, denial.status, denial.code)
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[signupSendState]{
		MaximumDuration: c.MaximumDuration,
		Reject:          reject,
		Decode: func(r *http.Request) (signupSendState, error) {
			s := signupSendState{out: signupSendResponseFor(r)}
			if r.URL.Path != "/v1/phone/send-verification" || r.URL.EscapedPath() != r.URL.Path {
				return s, failure{404, "not_found", 0}
			}
			if r.Method != http.MethodPost {
				return s, failure{405, "method_not_allowed", 0}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			key, present, err := decoder.body.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = decoder.network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant {
				return s, failure{421, "misdirected_request", 0}
			}
			if s.facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := decoder.origin.CheckBound(r, c.Origin); err != nil {
				return s, failure{403, "origin_denied", 0}
			}
			bearer, found, err := decoder.body.CookieBearer(r, "__Host-identity_flow", identityhttp.HeaderRequired)
			if err != nil || !found {
				return s, identityhttp.ErrInvalidInput
			}
			deviceCookie, found, err := decoder.body.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
			if err != nil || !found {
				return s, identityhttp.ErrInvalidInput
			}
			s.device, err = decoder.devices.Resolve(r.Context(), c.Now(), s.facts.TenantID(), string(c.Origin), deviceCookie.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder.body, r)
			if err != nil {
				if r.Context().Err() != nil {
					return s, identityhttp.ErrUnavailable
				}
				return s, identityhttp.ErrInvalidInput
			}
			var flowID string
			if !closedFields(fields, map[string]any{"flowID": &flowID, "number": &s.raw}) {
				return s, identityhttp.ErrInvalidInput
			}
			id, err := identity.ParsePreAuthTransactionID(flowID)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			flow, err := otp.NewPreAuthSendFlow(id, bearer)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.request = otp.SendRequest{TenantID: s.facts.TenantID(), Caller: caller(s.facts.TenantID()), Flow: flow,
				Channel: otp.ChannelSMS, Purpose: otp.PurposePhoneVerification, TargetID: "identity.phone.verify",
				Network: s.facts.ClientIP().String(), Device: s.device.DeviceID(), IdempotencyKey: key}
			return s, nil
		},
		Authenticate: func(r *http.Request, s signupSendState) (signupSendState, error) {
			if err := rateError(c.DeliveryRate.AdmitDeliveryIP(r.Context(), s.facts, "identity.phone.send-verification")); err != nil {
				return s, err
			}
			number, err := numbers.Canonicalize(r.Context(), s.raw)
			if err != nil {
				if r.Context().Err() != nil {
					return s, identityhttp.ErrUnavailable
				}
				return s, identityhttp.ErrInvalidInput
			}
			canonical, err := number.DeliveryNumber()
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			s.request.Destination, err = otp.NewDestinationInput(canonical)
			if err != nil || s.request.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.raw = ""
			return s, nil
		},
		Admit: func(r *http.Request, s signupSendState) error {
			return rateError(c.DeliveryRate.AdmitDeliveryIdentifier(r.Context(), s.facts, identityhttp.AuthRateRequest{
				OperationID: "identity.phone.send-verification", Identifier: s.request.Destination.Value(),
			}))
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s signupSendState) {
			if now := c.Now(); now.IsZero() || !now.Before(s.device.ExpiresAt()) {
				reject(w, r, identityhttp.ErrInvalidInput)
				return
			}
			s.out.CommitOutcome = "unknown"
			result, nativeErr := c.Service.Send(r.Context(), s.request)
			if result.CommandID != "" {
				if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				s.out.CommandID = result.CommandID
			}
			if result.CommandID != "" || result.Outcome == identity.CommitOutcomeConflict || result.Outcome == identity.CommitOutcomeInProgress {
				if known := outcome(result.Outcome); known != "none" {
					s.out.CommitOutcome = known
				}
			}
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			// The number's send family refused it, definitely, whether or not
			// the number is taken: nothing was sent; retry after RetryAfter
			// with a new Idempotency-Key.
			if limited, ok := errors.AsType[otp.SendLimitedError](nativeErr); ok && limited.RetryAfter >= time.Second && limited.RetryAfter <= time.Hour {
				s.out.CommitOutcome = "not_committed"
				reject(w, r, failure{429, "rate_limited", limited.RetryAfter})
				return
			}
			var denied identity.ForbiddenError
			if errors.As(nativeErr, &denied) {
				if result.CommandID == "" && result.Outcome == 0 {
					s.out.CommitOutcome = "none"
				}
				reject(w, r, failure{403, "denied", 0})
				return
			}
			if result.Outcome == identity.CommitOutcomeConflict {
				reject(w, r, failure{409, "conflict", 0})
				return
			}
			if result.Outcome == identity.CommitOutcomeInProgress {
				reject(w, r, failure{409, "in_progress", result.RetryAfter})
				return
			}
			if nativeErr != nil || result.CommandID == "" || result.Outcome != identity.CommitOutcomeCommitted {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			s.out.Accepted = true
			writeSignupSendResponse(w, s.out, http.StatusAccepted, "")
		},
	})
	if err != nil {
		return nil, err
	}
	return &signupSendHandler{pipeline: pipeline}, nil
}

func signupSendResponseFor(r *http.Request) *signupSendResponse {
	if r != nil {
		if out, ok := r.Context().Value(signupSendAttemptKey{}).(*signupSendResponse); ok {
			return out
		}
	}
	return &signupSendResponse{CommitOutcome: "none"}
}

func writeSignupSendResponse(w http.ResponseWriter, out *signupSendResponse, status int, code string) {
	out.Error = code
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

type signupSendHandler struct{ pipeline http.Handler }

func (h *signupSendHandler) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if h == nil || h.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	pipeline, err := identityhttp.WithOperationMiddleware(h.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &signupSendHandler{pipeline: pipeline}, nil
}

// Send never owns credential publication, including middleware short circuits
// and trailers. Keep this guard outside the rebindable operation pipeline.
func (h *signupSendHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), signupSendAttemptKey{}, &signupSendResponse{CommitOutcome: "none"}))
	}
	protect := func() {
		for name := range w.Header() {
			if strings.HasPrefix(strings.ToLower(name), "trailer:") || strings.EqualFold(name, "Trailer") || strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "Cache-Control") || strings.EqualFold(name, "X-Content-Type-Options") {
				delete(w.Header(), name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}
	protect()
	writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) { protect(); next(status) }
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(body []byte) (int, error) { protect(); return next(body) }
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() { protect(); next() }
		},
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error { protect(); return next() }
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(body io.Reader) (int64, error) { protect(); return next(body) }
		},
	})
	defer protect()
	h.pipeline.ServeHTTP(writer, r)
}
