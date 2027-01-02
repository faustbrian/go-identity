package magiclinkhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// A binding without a pipeline refuses every middleware, so no route is
// served without the guard it wraps.
func TestCoverageBindingWithoutPipelineRefuses(t *testing.T) {
	for name, bind := range map[string]func() (http.Handler, error){
		"request nil":   func() (http.Handler, error) { return (*requestPipeline)(nil).WithOperationMiddleware(nil) },
		"request empty": func() (http.Handler, error) { return (&requestPipeline{}).WithOperationMiddleware(nil) },
		"consume nil":   func() (http.Handler, error) { return (*consumePipeline)(nil).WithOperationMiddleware(nil) },
		"consume empty": func() (http.Handler, error) { return (&consumePipeline{}).WithOperationMiddleware(nil) },
	} {
		h, err := bind()
		if h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("a binding without a pipeline bound", name, h, err)
		}
	}
}

// The public error values name only their fixed classification.
func TestCoveragePublicErrorsNameOnlyTheirCode(t *testing.T) {
	if got := consumePublicError("denied").Error(); got != "denied" {
		t.Fatal("consume public error", got)
	}
	if got := requestPublicError("denied").Error(); got != "denied" {
		t.Fatal("request public error", got)
	}
	if got := (failure{status: http.StatusForbidden, code: "denied"}).Error(); got != "identity.magiclink.http.denied" {
		t.Fatal("failure error", got)
	}
}

// After the consume guard commits a status, a flush reaches the writer; before
// it, the flush is held, so no bytes leave ahead of the result.
func TestCoverageConsumeFlushAfterCommitReachesWriter(t *testing.T) {
	for _, committed := range []bool{false, true} {
		inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if committed {
				w.WriteHeader(http.StatusNoContent)
			}
			w.(http.Flusher).Flush()
		})
		rec := httptest.NewRecorder()
		guard := &consumePipeline{pipeline: inner}
		guard.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
		if rec.Flushed != committed {
			t.Fatal("flush reached the writer", committed, rec.Flushed)
		}
	}
}

// The error-returning flush follows the same rule behind a writer that has
// FlushError without http.Flusher.
func TestCoverageConsumeFlushErrorAfterCommitReachesWriter(t *testing.T) {
	for _, committed := range []bool{false, true} {
		inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if committed {
				w.WriteHeader(http.StatusNoContent)
			}
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Fatal("controller flush failed", err)
			}
		})
		rec := httptest.NewRecorder()
		guard := &consumePipeline{pipeline: inner}
		guard.ServeHTTP(flushErrorOnlyWriter{rec}, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
		if rec.Flushed != committed {
			t.Fatal("controller flush reached the writer", committed, rec.Flushed)
		}
	}
}

// The localization registries register only these fixed identities, in this
// order, into a fresh registry; every registration succeeds.
func TestExclusionProofFixedErrorCodesRegister(t *testing.T) {
	for name, register := range map[string]func(*i18n.ErrorRegistry) error{
		"consume": func(registry *i18n.ErrorRegistry) error {
			for _, code := range consumePublicErrorCodes {
				id := consumePublicError(code).ErrorIdentity()
				if err := registry.Register(id, i18n.MessageID(id), i18n.ParameterSchema{}); err != nil {
					return err
				}
			}
			for _, code := range []string{"signup_disabled", "risk_denied"} {
				if err := registry.Register(consumePublicError(code).ErrorIdentity(), i18n.MessageID(consumePublicError("denied").ErrorIdentity()), i18n.ParameterSchema{}); err != nil {
					return err
				}
			}
			return nil
		},
		"request": func(registry *i18n.ErrorRegistry) error {
			for _, code := range requestPublicErrorCodes {
				id := requestPublicError(code).ErrorIdentity()
				if err := registry.Register(id, i18n.MessageID(id), i18n.ParameterSchema{}); err != nil {
					return err
				}
			}
			for _, code := range []string{"signup_disabled", "captcha_rejected"} {
				if err := registry.Register(requestPublicError(code).ErrorIdentity(), i18n.MessageID(requestPublicError("denied").ErrorIdentity()), i18n.ParameterSchema{}); err != nil {
					return err
				}
			}
			return nil
		},
	} {
		if err := register(i18n.NewErrorRegistry()); err != nil {
			t.Fatal("a fixed public error code does not register", name, err)
		}
	}
}
