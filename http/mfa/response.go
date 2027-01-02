package mfahttp

import (
	"context"
	"io"
	"net/http"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/felixge/httpsnoop"
)

type responsePipeline struct{ pipeline http.Handler }

func (p *responsePipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &responsePipeline{pipeline: h}, nil
}

func (p *responsePipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := &attempt{out: TOTPVerifyResponse{CommitOutcome: "none"}}
	r = r.WithContext(context.WithValue(r.Context(), attemptKey{}, a))
	defer func() {
		_ = a.proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		a.cookie, a.csrf, a.trustedCookie, a.csrfCookie = "", "", "", ""
		a.trustedDelivery = nil
	}()
	var committed, committing bool
	var cookies []string
	var csrf string
	protect := func() {
		for name := range w.Header() {
			if strings.HasPrefix(name, http.TrailerPrefix) || strings.EqualFold(name, "Trailer") || strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "X-MFA-Token") || strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Location") || strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "Cache-Control") || strings.EqualFold(name, "X-Content-Type-Options") {
				delete(w.Header(), name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		c, s := cookies, csrf
		if !committed && committing && a.out.SignedIn && a.ctx != nil && a.ctx.Err() == nil {
			c, s = []string{a.cookie}, a.csrf
			if a.csrfCookie != "" {
				c = append(c, a.csrfCookie)
			}
			if a.trustedCookie != "" {
				c = append(c, a.trustedCookie)
			}
		}
		if len(c) != 0 && c[0] != "" && s != "" {
			for _, cookie := range c {
				w.Header().Add("Set-Cookie", cookie)
			}
			w.Header().Set("X-CSRF-Token", s)
		}
		if a.clearHandoff {
			// Every answer to a handoff-cookie request spends the cookie,
			// refusals included, so its bearer is never presented twice.
			w.Header().Add("Set-Cookie", oauthMFAHandoffClearing)
		}
	}
	commit := func(status int) {
		// A response committed before the result, by an early middleware
		// write, delivered no credential: a later sign-in is demoted like a
		// failed commit, so the body never claims what the browser did not
		// receive.
		if committed && len(cookies) == 0 && a.out.SignedIn {
			a.trustedDelivery = nil
			a.cookie, a.csrf, a.trustedCookie, a.csrfCookie = "", "", "", ""
			a.out.SignedIn = false
			a.out.RecoveryRequired = nil
			a.out.SessionID = ""
			a.out.Error = "unavailable"
		}
		if !committed && a.out.SignedIn {
			valid := status == http.StatusOK && a.ctx != nil && a.ctx.Err() == nil && a.fresh != nil && a.fresh()
			if valid && a.trustedDelivery != nil {
				var err error
				a.trustedCookie, err = a.trustedDelivery()
				valid = err == nil
			}
			a.trustedDelivery = nil
			if !valid {
				a.cookie, a.csrf, a.trustedCookie, a.csrfCookie = "", "", "", ""
				a.out.SignedIn = false
				a.out.RecoveryRequired = nil
				a.out.SessionID = ""
				a.out.Error = "unavailable"
			}
		}
		committing = true
		protect()
		committing = false
		if !committed {
			for _, cookie := range w.Header().Values("Set-Cookie") {
				if cookie != oauthMFAHandoffClearing {
					cookies = append(cookies, cookie)
				}
			}
			csrf = w.Header().Get("X-CSRF-Token")
			committed = true
		}
	}
	protect()
	defer protect()
	writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) {
				if status >= 200 {
					commit(status)
					if status == http.StatusOK && a.out.Error == "unavailable" {
						status = http.StatusServiceUnavailable
					}
				} else {
					protect()
				}
				next(status)
			}
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(body []byte) (int, error) { commit(http.StatusOK); return next(body) }
		},
		// A flush before any status carries no bytes and must not commit a
		// 200 ahead of the result.
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() {
				if committed {
					commit(http.StatusOK)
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
				commit(http.StatusOK)
				return next()
			}
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(body io.Reader) (int64, error) { commit(http.StatusOK); return next(body) }
		},
	})
	p.pipeline.ServeHTTP(writer, r)
}

// oauthMFAHandoffCookie is http/oauth's MFAHandoffCookie: a redirect or
// form-post OAuth signin's MFA challenge bearer, scoped to these routes.
const oauthMFAHandoffCookie = "__Secure-identity_mfa_handoff"

// oauthMFAHandoffClearing expires that cookie at its exact scope.
const oauthMFAHandoffClearing = oauthMFAHandoffCookie + "=; Path=/v1/mfa; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
