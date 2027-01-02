package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

var metadataDocument = identityhttp.DocumentConfig{Title: "Identity", Version: "1"}

// A session that expires after authentication, before admission, is refused
// as unavailable before the rate budget is charged or policy consulted.
func TestProtectedMetadataRefusesASessionExpiredBeforeAdmission(t *testing.T) {
	f := newFixture(t, session.CredentialBearer)
	decided := false
	engine := metadataPolicy(t, authorization.Allow, "user-a", "tenant-a")
	c := metadataSessionConfig(f, metadataAuthorizer(func(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
		decided = true
		return engine.Decide(ctx, r)
	}))
	var advance atomic.Bool
	originalNow := f.config.Now
	c.Read.Now = func() time.Time {
		if advance.Load() {
			return originalNow().Add(20 * time.Second)
		}
		return originalNow()
	}
	hook := logoutMiddleware(identityhttp.MiddlewareAfterAuth, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		advance.Store(true)
		next.ServeHTTP(w, r)
	})
	h, doc, err := sessionhttp.NewMetadataRouter(context.Background(), metadataDocument, c, identityhttp.FeatureServices{}, []identityhttp.MiddlewareDescriptor{hook})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, metadataSessionRequest(f, true))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "{\"error\":\"unavailable\"}\n" || decided || w.Body.String() == string(doc.JSON()) {
		t.Fatal("an expired session reached admission", w.Code, w.Body.String(), decided)
	}
}

// An unavailable rate budget refuses the read as unavailable, without a
// Retry-After and without consulting policy.
func TestProtectedMetadataRefusesWhenTheRateBudgetIsUnavailable(t *testing.T) {
	f := newFixture(t, session.CredentialBearer)
	h, _, err := sessionhttp.NewMetadataRouter(context.Background(), metadataDocument, metadataSessionConfig(f, metadataPolicy(t, authorization.Allow, "user-a", "tenant-a")), identityhttp.FeatureServices{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.config.Rate.Close()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, metadataSessionRequest(f, true))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "" || w.Body.String() != "{\"error\":\"unavailable\"}\n" {
		t.Fatal("an unavailable rate budget did not refuse the read", w.Code, w.Header(), w.Body.String())
	}
}

// expiringContext reports no error for its first check and cancellation
// after, so construction sees the caller's context end after the router is
// built.
type expiringContext struct {
	context.Context
	checks atomic.Int32
}

func (c *expiringContext) Err() error {
	if c.checks.Add(1) == 1 {
		return nil
	}
	return context.Canceled
}

// Construction refuses a policy name with a non-printable byte, a document
// the router refuses, and a caller context that ended while the router was
// being built; none publishes a handler.
func TestProtectedMetadataConstructionRefusals(t *testing.T) {
	f := newFixture(t, session.CredentialBearer)
	valid := metadataSessionConfig(f, metadataPolicy(t, authorization.Allow, "user-a", "tenant-a"))
	spaced := valid
	spaced.Action = "metadata read"
	for name, build := range map[string]func() (http.Handler, identityhttp.OpenAPIDocument, error){
		"non-printable-action": func() (http.Handler, identityhttp.OpenAPIDocument, error) {
			return sessionhttp.NewMetadataRouter(context.Background(), metadataDocument, spaced, identityhttp.FeatureServices{}, nil)
		},
		"refused-router": func() (http.Handler, identityhttp.OpenAPIDocument, error) {
			return sessionhttp.NewMetadataRouter(context.Background(), identityhttp.DocumentConfig{}, valid, identityhttp.FeatureServices{}, nil)
		},
		"context-ended-during-build": func() (http.Handler, identityhttp.OpenAPIDocument, error) {
			return sessionhttp.NewMetadataRouter(&expiringContext{Context: context.Background()}, metadataDocument, valid, identityhttp.FeatureServices{}, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, doc, err := build()
			if err == nil || h != nil || len(doc.JSON()) != 0 {
				t.Fatal("a refused construction published a handler", err)
			}
			if name == "context-ended-during-build" && !errors.Is(err, context.Canceled) {
				t.Fatal("the ended context was not reported", err)
			}
		})
	}
}
