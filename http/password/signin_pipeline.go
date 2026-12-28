package passwordhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

type signinAttempt struct {
	secret              primitive.Secret
	captcha             []byte
	out                 SigninResponse
	attempted           bool
	cookie, csrf        string
	csrfCookie          string
	lastLoginMethod     string
	ctx                 context.Context
	child               capability.Proof
	requiredChild       capability.Proof
	requiredChange      string
	challenge           string
	deliveryFresh       func() bool
	commitTrustedDevice func() (string, bool)
	trustedDeviceCookie string
}
type signinAttemptKey struct{}

// SigninState retains immutable request-local original custody, not a user
// principal or reusable authority. Do not retain it beyond synchronous hooks.
type SigninState struct {
	facts         identityhttp.NetworkFacts
	request       password.SigninRequest
	device        session.BrowserDevice
	trustedDevice session.Token
	identifier    string
	attempt       *signinAttempt
}

// Attempt returns detached safe metadata; true means native Handle entered,
// not commitment or credential delivery. Recovery never grants permission.
func (s SigninState) Attempt() (SigninResponse, bool) {
	if s.attempt == nil {
		return SigninResponse{CommitOutcome: "none"}, false
	}
	out := s.attempt.out
	if out.Recovery != nil {
		copy := *out.Recovery
		out.Recovery = &copy
	}
	return out, s.attempt.attempted
}

// Format redacts private request custody.
func (SigninState) Format(s fmt.State, _ rune) {
	io.WriteString(s, "passwordhttp.SigninState(redacted)")
}

// MarshalJSON denies implicit state export.
func (SigninState) MarshalJSON() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

// MarshalText denies implicit state export.
func (SigninState) MarshalText() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

// LogValue returns a fixed redacted marker.
func (SigninState) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.SigninState(redacted)")
}

func signinAttemptFor(r *http.Request) *signinAttempt {
	if r != nil {
		if a, ok := r.Context().Value(signinAttemptKey{}).(*signinAttempt); ok {
			return a
		}
	}
	return &signinAttempt{out: SigninResponse{CommitOutcome: "none"}}
}
func signinRateError(out identityhttp.AuthRateResult, err error) error {
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return failure{status: 429, code: "rate_limited", retry: out.RetryAfter}
	}
	if errors.Is(err, identityhttp.ErrRateUnavailable) {
		return failure{status: 503, code: "rate_limiter_unavailable"}
	}
	if err != nil || !out.Allowed {
		return identityhttp.ErrUnavailable
	}
	return nil
}
func signinOutcome(out identity.CommitOutcome) string {
	switch out {
	case identity.CommitOutcomeCommitted:
		return "committed"
	case identity.CommitOutcomeNotCommitted:
		return "not_committed"
	case identity.CommitOutcomeUnknown:
		return "unknown"
	case identity.CommitOutcomeConflict:
		return "conflict"
	case identity.CommitOutcomeInProgress:
		return "in_progress"
	}
	return "unknown"
}
func writeSigninResponse(w http.ResponseWriter, status int, out *SigninResponse) {
	// The custody wrapper may normalize an expired challenge at commitment.
	// Serialize the resulting safe metadata, not a pre-commit stale copy.
	w.WriteHeader(status)
	data, err := json.Marshal(out)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	w.Write(append(data, '\n'))
}

type signinPipeline struct{ pipeline http.Handler }

func (p *signinPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &signinPipeline{pipeline: h}, nil
}
func (p *signinPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := &signinAttempt{out: SigninResponse{CommitOutcome: "none"}}
	defer func() {
		a.secret.Destroy()
		clear(a.captcha)
		_ = a.child.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		//glippy:ignore context/no-background -- deferred custody erasure must survive request cancellation; this synchronous no-op performs no I/O.
		_ = a.requiredChild.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		a.challenge = ""
		a.requiredChange = ""
	}()
	r = r.WithContext(context.WithValue(r.Context(), signinAttemptKey{}, a))
	servePasswordPipelineWithCustody(w, r, p.pipeline, func() passwordResponseCustody {
		if a.out.SignedIn && a.ctx != nil && a.ctx.Err() == nil {
			return passwordResponseCustody{cookie: a.cookie, csrf: a.csrf, csrfCookie: a.csrfCookie, lastLoginMethod: a.lastLoginMethod, trustedDevice: a.trustedDeviceCookie}
		}
		if a.out.ChallengeRequired && a.ctx != nil && a.ctx.Err() == nil {
			return passwordResponseCustody{challenge: a.challenge}
		}
		if a.out.PasswordChangeRequired && a.ctx != nil && a.ctx.Err() == nil {
			return passwordResponseCustody{requiredChange: a.requiredChange}
		}
		return passwordResponseCustody{}
	}, func(status int) int {
		if a.commitTrustedDevice != nil && a.out.SignedIn {
			var fresh bool
			if status == http.StatusOK && a.ctx != nil && a.ctx.Err() == nil {
				a.trustedDeviceCookie, fresh = a.commitTrustedDevice()
			}
			if !fresh {
				a.out.SignedIn, a.out.SessionID, a.out.Error = false, "", "unavailable"
				if status == http.StatusOK {
					return http.StatusServiceUnavailable
				}
			}
		}
		if a.out.ChallengeRequired && (status != http.StatusOK || a.ctx == nil || a.ctx.Err() != nil || a.deliveryFresh == nil || !a.deliveryFresh()) {
			a.challenge = ""
			a.out.ChallengeRequired = false
			a.out.ChallengeID, a.out.ChallengeMethod, a.out.ChallengeExpiresAt = "", "", ""
			a.out.Error = "unavailable"
			if status == http.StatusOK {
				return http.StatusServiceUnavailable
			}
		}
		if a.out.PasswordChangeRequired && (status != http.StatusOK || a.ctx == nil || a.ctx.Err() != nil || a.deliveryFresh == nil || !a.deliveryFresh()) {
			a.requiredChange = ""
			a.out.PasswordChangeRequired = false
			a.out.PasswordChangeID, a.out.PasswordChangeExpiresAt = "", ""
			a.out.Error = "unavailable"
			if status == http.StatusOK {
				return http.StatusServiceUnavailable
			}
		}
		return status
	}, func() {
		// Committed early with nothing delivered: no later sign-in,
		// challenge or required change may be claimed.
		if a.out.SignedIn || a.out.ChallengeRequired || a.out.PasswordChangeRequired {
			a.cookie, a.csrf, a.csrfCookie, a.lastLoginMethod, a.trustedDeviceCookie = "", "", "", "", ""
			a.challenge, a.requiredChange = "", ""
			a.out.SignedIn, a.out.SessionID = false, ""
			a.out.ChallengeRequired = false
			a.out.ChallengeID, a.out.ChallengeMethod, a.out.ChallengeExpiresAt = "", "", ""
			a.out.PasswordChangeRequired = false
			a.out.PasswordChangeID, a.out.PasswordChangeExpiresAt = "", ""
			a.out.Error = "unavailable"
		}
	})
}
