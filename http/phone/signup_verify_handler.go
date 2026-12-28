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

// This private selection mounts no route or feature. Service is the same native
// owner for original-source authentication and consuming Verify; a separate
// caller-supplied source cannot substitute authority. Owners and the prompt
// clock remain borrowed and concurrency-safe; construction performs no IO.
type signupVerifyHandlerConfig struct {
	signupVerifyDecodeConfig
	Service          phone.SignupVerifier
	VerificationRate *identityhttp.ChallengeVerificationRateLimiter
	ActorID          identity.ActorID
	PolicyRevision   authorization.Revision
	Audience         string
	SessionCookie    session.CookiePolicy
	MaximumDuration  time.Duration
}

func (signupVerifyHandlerConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.signupVerifyHandlerConfig(redacted)")
}
func (signupVerifyHandlerConfig) MarshalJSON() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}
func (signupVerifyHandlerConfig) MarshalText() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}

type signupVerifyAttempt struct {
	out          signupVerifyResponse
	cookie, csrf string
	ctx          context.Context
}
type signupVerifyAttemptKey struct{}

type signupVerifyState struct {
	input    signupVerifyInput
	request  phone.SignupVerifyRequest
	original phone.SignupVerifySourceBindings
	*signupVerifyAttempt
}

func (signupVerifyState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.signupVerifyState(redacted)")
}
func (signupVerifyState) MarshalJSON() ([]byte, error) { return nil, phone.ErrVerificationDisclosure }
func (signupVerifyState) MarshalText() ([]byte, error) { return nil, phone.ErrVerificationDisclosure }

func newSignupVerifyHandler(c signupVerifyHandlerConfig) (http.Handler, error) {
	if nilOwner(c.Service) || !c.VerificationRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || c.Audience == "" || len(c.Audience) > 256 {
		return nil, identityhttp.ErrInvalidInput
	}
	decoder, err := newSignupVerifyDecoder(c.signupVerifyDecodeConfig)
	if err != nil {
		return nil, err
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil || cookie.Name == "__Host-identity_flow" || cookie.Name == "__Host-identity_device" {
		return nil, identityhttp.ErrInvalidInput
	}
	caller := func(tenant identity.TenantID) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)},
			Tenant:  authorization.TenantID(tenant), Action: "identity.phone.verify",
			Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.verify"},
		}}
	}
	if caller("configuration").Validate() != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[signupVerifyState]{
		MaximumDuration: c.MaximumDuration,
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			a := signupVerifyAttemptFor(r)
			a.cookie, a.csrf = "", ""
			a.out.Verified, a.out.SessionID = false, ""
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
			writeSignupVerifyResponse(w, a, denial.status, denial.code)
		},
		Decode: func(r *http.Request) (signupVerifyState, error) {
			s := signupVerifyState{signupVerifyAttempt: signupVerifyAttemptFor(r)}
			input, err := decoder.decode(r)
			if err != nil {
				return s, err
			}
			s.input = input
			s.request = phone.SignupVerifyRequest{TenantID: input.facts.TenantID(), Caller: caller(input.facts.TenantID()), Flow: input.flow, SendCommandID: input.send, Code: input.code}
			if s.request.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s signupVerifyState) (signupVerifyState, error) {
			if err := rateError(c.VerificationRate.AdmitIP(r.Context(), s.input.facts)); err != nil {
				return s, err
			}
			request := s.request
			source, err := c.Service.ResolvePhoneSignupVerifySource(r.Context(), phone.SignupVerifySourceRequest{TenantID: request.TenantID, Caller: request.Caller, Flow: request.Flow, SendCommandID: request.SendCommandID})
			original, bindingErr := source.Bindings()
			_, flowID, _, flowErr := request.Flow.Bindings()
			now := c.Now()
			if err != nil || bindingErr != nil || flowErr != nil || r.Context().Err() != nil || original.TenantID != request.TenantID || string(original.PreAuthTransactionID) != flowID || original.SendCommandID != request.SendCommandID || !original.Signup || original.Purpose != otp.PurposePhoneVerification || original.Channel != otp.ChannelSMS || !signupVerifySourceCurrent(original, now) {
				return s, identityhttp.ErrUnavailable
			}
			// The portable native source authenticates original pre-auth/Send
			// custody, but projects no retained device ID. Signed device decoding
			// cannot establish equality with an unprojected original device.
			s.original = original
			return s, nil
		},
		Admit: func(r *http.Request, s signupVerifyState) error {
			if !signupVerifySourceCurrent(s.original, c.Now()) {
				return identityhttp.ErrUnavailable
			}
			return rateError(c.VerificationRate.AdmitPhoneSignupChallenge(r.Context(), s.input.facts, identityhttp.PhoneSignupVerificationRateRequest{
				AnonymousFlowID: s.original.PreAuthTransactionID, ChallengeID: s.original.ChallengeID,
				ChallengeLifetime: s.original.ExpiresAt.Sub(s.original.IssuedAt),
			}))
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s signupVerifyState) {
			if !signupVerifySourceCurrent(s.original, c.Now()) {
				writeSignupVerifyResponse(w, s.signupVerifyAttempt, 503, "unavailable")
				return
			}
			s.ctx = r.Context()
			s.out.CommitOutcome = "unknown"
			result, nativeErr := c.Service.Verify(r.Context(), s.request)
			out, cookie, csrf, err := projectSignupVerifyResult(r.Context(), signupVerifyExpected{TenantID: s.request.TenantID, SendCommandID: s.request.SendCommandID, ChallengeID: s.original.ChallengeID, Audience: c.Audience, Cookie: c.SessionCookie, Now: c.Now()}, result, nativeErr)
			s.out = out
			if err != nil || r.Context().Err() != nil {
				s.out.Verified, s.out.SessionID = false, ""
				writeSignupVerifyResponse(w, s.signupVerifyAttempt, 503, "unavailable")
				return
			}
			s.cookie, s.csrf = cookie, csrf
			writeSignupVerifyResponse(w, s.signupVerifyAttempt, 200, "")
		},
	})
	if err != nil {
		return nil, err
	}
	return &signupVerifyHandler{pipeline: pipeline}, nil
}

func signupVerifySourceCurrent(original phone.SignupVerifySourceBindings, now time.Time) bool {
	lifetime := original.ExpiresAt.Sub(original.IssuedAt)
	// The database clock stamped the OTP challenge and the application clock
	// reads now, so the challenge may lead now by identity.MaximumStampLead.
	at, err := identity.DeadlineInstant(now, original.IssuedAt)
	return err == nil && at.Before(original.ExpiresAt) && lifetime >= time.Second && lifetime <= 24*time.Hour && lifetime%time.Microsecond == 0
}

func signupVerifyAttemptFor(r *http.Request) *signupVerifyAttempt {
	if r != nil {
		if a, ok := r.Context().Value(signupVerifyAttemptKey{}).(*signupVerifyAttempt); ok {
			return a
		}
	}
	return &signupVerifyAttempt{out: signupVerifyResponse{CommitOutcome: "none"}}
}

func writeSignupVerifyResponse(w http.ResponseWriter, a *signupVerifyAttempt, status int, code string) {
	a.out.Error = code
	data, err := json.Marshal(a.out)
	if err != nil {
		a.cookie, a.csrf = "", ""
		status, data = 503, []byte(`{"error":"unavailable"}`)
	}
	w.WriteHeader(status)
	// The binding decides delivery at the status: a result it demoted there,
	// after an early commit, is encoded as demoted.
	if err == nil {
		if data, err = json.Marshal(a.out); err != nil {
			data = []byte(`{"error":"unavailable"}`)
		}
	}
	_, _ = w.Write(append(data, '\n'))
}

type signupVerifyHandler struct{ pipeline http.Handler }

// Rebinding retains the frozen native owner and the outer credential guard,
// matching the existing OTP signin response-custody boundary.
func (h *signupVerifyHandler) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if h == nil || h.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	pipeline, err := identityhttp.WithOperationMiddleware(h.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &signupVerifyHandler{pipeline: pipeline}, nil
}

func (h *signupVerifyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := &signupVerifyAttempt{out: signupVerifyResponse{CommitOutcome: "none"}}
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), signupVerifyAttemptKey{}, a))
	}
	var committed bool
	var deliveredCookie, deliveredCSRF string
	protect := func() {
		for name := range w.Header() {
			if strings.HasPrefix(strings.ToLower(name), "trailer:") || strings.EqualFold(name, "Trailer") || strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "Cache-Control") || strings.EqualFold(name, "X-Content-Type-Options") || strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "Location") {
				delete(w.Header(), name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		cookie, csrf := deliveredCookie, deliveredCSRF
		if !committed && a.out.Verified && a.ctx != nil && a.ctx.Err() == nil {
			cookie, csrf = a.cookie, a.csrf
		}
		if cookie != "" && csrf != "" {
			w.Header().Set("Set-Cookie", cookie)
			w.Header().Set("X-CSRF-Token", csrf)
		}
	}
	commit := func() {
		// A response committed before the result, by an early middleware
		// write, delivered no credential: a later verified signup is demoted
		// like a failed commit, so the body never claims a session the
		// browser did not receive.
		if committed && deliveredCookie == "" && a.out.Verified {
			a.cookie, a.csrf = "", ""
			a.out.Verified, a.out.SessionID = false, ""
			a.out.Error = "unavailable"
		}
		protect()
		if !committed {
			deliveredCookie, deliveredCSRF = w.Header().Get("Set-Cookie"), w.Header().Get("X-CSRF-Token")
			committed = true
		}
	}
	protect()
	writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) {
				if status >= 200 {
					commit()
				} else {
					protect()
				}
				next(status)
			}
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(body []byte) (int, error) { commit(); return next(body) }
		},
		// A flush before any status carries no bytes and must not commit a
		// 200 ahead of the result.
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() {
				if committed {
					commit()
					next()
				}
			}
		},
		// The error-returning flush follows the same rule, whatever the
		// writer chain below resolves it to.
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error {
				if !committed {
					return nil
				}
				commit()
				return next()
			}
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(body io.Reader) (int64, error) { commit(); return next(body) }
		},
	})
	defer protect()
	h.pipeline.ServeHTTP(writer, r)
}
