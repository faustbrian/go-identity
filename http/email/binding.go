package emailhttp

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/felixge/httpsnoop"
)

// The no-session profile never acquires credential response custody. Protect
// final commitment and middleware unwind, including noncanonical header names
// and magic Trailer: fields that net/http publishes only after handler return.
type confirmationPipeline struct{ pipeline http.Handler }

func (p *confirmationPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &confirmationPipeline{pipeline: h}, nil
}
func (p *confirmationPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), attemptKey{}, &confirmationAttempt{out: ConfirmationResponse{CommitOutcome: "none"}}))
	}
	defer func() { attemptFor(r).challenge = "" }()
	// The first committing status decides the challenge once, as the http/otp
	// binding does: the body and X-MFA-Token both follow that one reading,
	// so a freshness boundary between them cannot split the response.
	var challengeDecided, challengeFresh bool
	fresh := func(a *confirmationAttempt) bool {
		if challengeDecided {
			return challengeFresh
		}
		return a.ctx != nil && a.ctx.Err() == nil && a.deliveryFresh != nil && a.deliveryFresh()
	}
	protect := func() {
		for name := range w.Header() {
			if strings.HasPrefix(name, http.TrailerPrefix) || strings.EqualFold(name, "Trailer") || strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "X-MFA-Token") || strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Location") || strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "Cache-Control") || strings.EqualFold(name, "X-Content-Type-Options") {
				delete(w.Header(), name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r != nil {
			a := attemptFor(r)
			if a.out.Signin != nil && a.out.Signin.SignedIn && a.cookie != "" && a.csrf != "" {
				w.Header().Set("Set-Cookie", a.cookie)
				w.Header().Set("X-CSRF-Token", a.csrf)
			}
			if a.out.Signin != nil && a.out.Signin.ChallengeRequired && !a.out.Signin.SignedIn && a.challenge != "" && fresh(a) {
				w.Header().Set("X-MFA-Token", a.challenge)
			}
		}
	}
	// A response committed before the result, by an early middleware write,
	// delivered no credential: a later sign-in or challenge is demoted like a
	// failed commit, so the body never claims what the browser did not
	// receive.
	var committed, delivered bool
	late := func() {
		if a := attemptFor(r); committed && !delivered && a.out.Signin != nil && (a.out.Signin.SignedIn || a.out.Signin.ChallengeRequired) {
			a.cookie, a.csrf, a.challenge = "", "", ""
			a.out.Signin.SignedIn, a.out.Signin.SessionID = false, ""
			a.out.Signin.ChallengeRequired = false
			a.out.Signin.ChallengeID, a.out.Signin.ChallengeMethod = "", ""
			a.out.Signin.ChallengeExpiresAt = time.Time{}
			a.out.Error = "unavailable"
		}
	}
	mark := func() {
		if !committed {
			committed = true
			delivered = w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-MFA-Token") != ""
		}
	}
	protect()
	defer protect()
	writer := httpsnoop.Wrap(w, httpsnoop.Hooks{WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
		return func(status int) {
			late()
			a := attemptFor(r)
			if a.out.Signin != nil && a.out.Signin.ChallengeRequired && !challengeDecided {
				challengeFresh = status == http.StatusOK && fresh(a)
				challengeDecided = true
			}
			if a.out.Signin != nil && a.out.Signin.ChallengeRequired && (status != http.StatusOK || !challengeFresh) {
				a.challenge = ""
				a.out.Address = nil
				a.out.Signin.ChallengeRequired = false
				a.out.Signin.ChallengeID, a.out.Signin.ChallengeMethod = "", ""
				a.out.Signin.ChallengeExpiresAt = time.Time{}
				a.out.Error = "unavailable"
				if status == http.StatusOK {
					status = http.StatusServiceUnavailable
				}
			}
			protect()
			if status >= 200 {
				mark()
			}
			next(status)
		}
	}, Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
		return func(body []byte) (int, error) { late(); protect(); mark(); return next(body) }
	}, Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
		// A flush before any status carries no bytes and must not commit a
		// 200 ahead of the result.
		return func() {
			if committed {
				late()
				protect()
				next()
			}
		}
	}, FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
		// The error-returning flush follows the same rule, whatever the
		// writer chain below resolves it to.
		return func() error {
			if !committed {
				return nil
			}
			late()
			protect()
			return next()
		}
	}, ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
		return func(body io.Reader) (int64, error) { late(); protect(); mark(); return next(body) }
	}})
	p.pipeline.ServeHTTP(writer, r)
}
