package phonehttp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

type signupRecoveryDispatch struct {
	signup, enrollment http.Handler
	decoder            *identityhttp.RequestDecoder
	maximumDuration    time.Duration
}

func newSignupRecoveryDispatch(c SignupVerificationConfig, signup, enrollment http.Handler) (http.Handler, error) {
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	return &signupRecoveryDispatch{signup: signup, enrollment: enrollment, decoder: decoder, maximumDuration: c.MaximumDuration}, nil
}

func (d *signupRecoveryDispatch) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	copy := *d
	var err error
	copy.signup, err = identityhttp.WithOperationMiddleware(d.signup, m)
	if err != nil {
		return nil, err
	}
	if d.enrollment != nil {
		copy.enrollment, err = identityhttp.WithOperationMiddleware(d.enrollment, m)
		if err != nil {
			return nil, err
		}
	}
	return &copy, nil
}

// The closed body selects a proof profile, never grants it. In particular a
// newly issued ambient session cookie cannot redirect original signup history
// into enrollment, and an enrollment denial can never fall back to pre-auth.
func (d *signupRecoveryDispatch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil {
		d.reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), d.maximumDuration)
	defer cancel()
	r = r.Clone(ctx)
	var retained bytes.Buffer
	// DecodeJSON bounds this capture to MaximumBodyBytes plus one byte and
	// rejects duplicate selectors before either proof profile is entered.
	r.Body = io.NopCloser(io.TeeReader(r.Body, &retained))
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](d.decoder, r)
	if err != nil {
		if ctx.Err() != nil {
			d.reject(w, http.StatusServiceUnavailable, "unavailable")
		} else {
			d.reject(w, http.StatusBadRequest, "invalid_request")
		}
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(retained.Bytes()))
	if raw, present := fields["method"]; present {
		var method string
		if json.Unmarshal(raw, &method) != nil || method != signupRecoveryMethod {
			d.reject(w, http.StatusBadRequest, "invalid_request")
			return
		}
		d.signup.ServeHTTP(w, r)
		return
	}
	if d.enrollment == nil {
		d.reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	d.enrollment.ServeHTTP(w, r)
}

func (*signupRecoveryDispatch) reject(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Del("Set-Cookie")
	w.Header().Del("X-CSRF-Token")
	writeSignupVerifyResponse(w, &signupVerifyAttempt{out: signupVerifyResponse{CommitOutcome: "none"}}, status, code)
}
