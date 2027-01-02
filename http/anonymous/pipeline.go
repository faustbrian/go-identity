package anonymoushttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/felixge/httpsnoop"
)

// All response custody is request-local. The operation pipeline owns the
// bounded context; wrappers cannot turn a completed command into permission
// to reveal credentials after that original context/validity has expired.
type browserAttempt struct {
	signin   SigninResponse
	deletion DeletionResponse
	upgrade  UpgradeResponse
	ctx      context.Context
	captcha  []byte
	cookies  []string
	csrf     string
	fresh    func() bool
	revoke   func()
}
type browserAttemptKey struct{}

func attemptFor(r *http.Request) *browserAttempt {
	a, _ := r.Context().Value(browserAttemptKey{}).(*browserAttempt)
	return a
}

type browserPipeline struct{ pipeline http.Handler }

func (p *browserPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &browserPipeline{pipeline: h}, nil
}

func (p *browserPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := &browserAttempt{signin: SigninResponse{CommitOutcome: "none"}, deletion: DeletionResponse{CommitOutcome: "none"}, upgrade: UpgradeResponse{CommitOutcome: "none"}}
	defer func() { clear(a.captcha) }()
	r = r.WithContext(context.WithValue(r.Context(), browserAttemptKey{}, a))
	committed := false
	protect := func(deliver bool) {
		for name := range w.Header() {
			if strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "Cache-Control") || strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "X-Content-Type-Options") || strings.EqualFold(name, "Location") {
				delete(w.Header(), name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !deliver {
			return
		}
		for _, cookie := range a.cookies {
			w.Header().Add("Set-Cookie", cookie)
		}
		if a.csrf != "" {
			w.Header().Set("X-CSRF-Token", a.csrf)
		}
	}
	commit := func(status int) int {
		if status >= 100 && status < 200 {
			// Informational headers are not credential delivery, even while the
			// pending native result is live. Only a final fresh commit may reveal.
			protect(false)
			return status
		}
		if committed {
			// A fresh result armed after an early middleware write was never
			// delivered: withdraw its credentials and demote its body.
			if a.fresh != nil {
				a.cookies, a.csrf, a.fresh = nil, "", nil
				if a.revoke != nil {
					a.revoke()
				}
			}
			return status
		}
		if a.fresh != nil && (status != http.StatusOK || a.ctx == nil || a.ctx.Err() != nil || !a.fresh()) {
			a.cookies, a.csrf = nil, ""
			if a.revoke != nil {
				a.revoke()
			}
			if status == http.StatusOK {
				status = http.StatusServiceUnavailable
			}
		}
		protect(true)
		committed = true
		// The first commit decided delivery; only a result armed later is
		// undelivered.
		a.fresh = nil
		return status
	}
	protect(true)
	writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) { next(commit(status)) }
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(b []byte) (int, error) {
				if !committed {
					w.WriteHeader(commit(http.StatusOK))
				}
				protect(true)
				return next(b)
			}
		},
		// A plain flush before any status carries no bytes and must not
		// commit a 200 ahead of the result.
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() {
				if committed {
					commit(http.StatusOK)
					protect(true)
					next()
				}
			}
		},
		// The error-returning flush still commits, so its writer's error
		// reaches the caller; a result armed after it is withdrawn.
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error {
				if !committed {
					w.WriteHeader(commit(http.StatusOK))
				} else {
					commit(http.StatusOK)
				}
				protect(true)
				return next()
			}
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(body io.Reader) (int64, error) {
				if !committed {
					w.WriteHeader(commit(http.StatusOK))
				}
				protect(true)
				return next(body)
			}
		},
	})
	defer func() {
		if !committed {
			w.WriteHeader(commit(http.StatusOK))
			return
		}
		protect(true)
	}()
	p.pipeline.ServeHTTP(writer, r)
}

// upgradeHandleStep runs as upgrade Handle reads its response custody. It
// returns the request unchanged in production; tests replace it to hand
// Handle a request without that custody.
var upgradeHandleStep = func(r *http.Request) *http.Request { return r }

// revealedWireStep runs between revealing an issued session token and
// parsing that wire before it enters a cookie. It returns the wire unchanged
// in production; tests replace it to prove a malformed wire is never set.
var revealedWireStep = func(wire string) string { return wire }

// signinDecodedBodyStep runs just after signin decodes its body. It does
// nothing in production; tests replace it to observe that the borrowed
// CAPTCHA token bytes are cleared once decoding ends.
var signinDecodedBodyStep = func(map[string]json.RawMessage) {}
