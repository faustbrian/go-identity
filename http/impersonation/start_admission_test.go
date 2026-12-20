package impersonationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
)

func TestApprovedStartRequiresSharedAdminQuota(t *testing.T) {
	for _, rate := range []impersonationhttp.StartRate{nil, (*directStartRate)(nil), &directStartRate{}} {
		c := startConfig(&startPort{t: t})
		c.Rate = rate
		if _, err := impersonationhttp.NewStartFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("approved Start bypassed its required shared administrative quota", err)
		}
	}
}

type admittedStartPort struct {
	*startPort
	attempts int
	actor    identity.UserID
}

func (p *admittedStartPort) StartWithAdmission(ctx context.Context, input impersonationpg.KeyedStartInput, admit func(context.Context, identity.UserID) error) (impersonationpg.StoppableActivationResult, error) {
	for range p.attempts {
		// Deliberately ignore denial: the HTTP owner must still withhold the
		// receipt if a native adapter violates its admission contract.
		_ = admit(ctx, p.actor)
	}
	return p.startPort.Start(ctx, input)
}

func TestApprovedStartCannotBypassAuthenticatedAdmission(t *testing.T) {
	for _, tc := range []struct {
		name          string
		attempts      int
		actor         identity.UserID
		retry         time.Duration
		err           error
		status, calls int
		wantRetry     string
	}{
		{"absent", 0, "request-admin", 0, nil, 503, 0, ""},
		{"repeated", 2, "request-admin", 0, nil, 503, 1, ""},
		{"invalid-actor", 1, "bad actor", 0, nil, 503, 0, ""},
		{"foreign-receipt", 1, "other-admin", 0, nil, 503, 1, ""},
		{"audited-limit", 1, "request-admin", 7 * time.Second, identityhttp.ErrRateLimited, 429, 1, "7"},
		{"absent-hint", 1, "request-admin", 0, identityhttp.ErrRateLimited, 503, 1, ""},
		{"fractional-hint", 1, "request-admin", 1500 * time.Millisecond, identityhttp.ErrRateLimited, 503, 1, ""},
		{"excessive-hint", 1, "request-admin", 61 * time.Second, identityhttp.ErrRateLimited, 503, 1, ""},
		{"success-hint", 1, "request-admin", time.Second, nil, 503, 1, ""},
		{"unavailable", 1, "request-admin", 0, errors.New("private backend diagnostic"), 503, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &admittedStartPort{startPort: &startPort{t: t, outcome: identity.CommitOutcomeCommitted}, attempts: tc.attempts, actor: tc.actor}
			rate := &directStartRate{requestRate{configured: true, retry: tc.retry, err: tc.err}}
			c := startConfig(nil)
			c.Native, c.Rate = p, rate
			f, err := impersonationhttp.NewStartFeature(c)
			if err != nil {
				t.Fatal(err)
			}
			h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil {
				t.Fatal(err)
			}
			w := serveStart(t, h, startRequest(startBody))
			if w.Code != tc.status || rate.calls != tc.calls || w.Header().Get("Retry-After") != tc.wantRetry {
				t.Fatal("approved Start bypassed or misreported shared admission", w.Code, rate.calls)
			}
			assertDirectStartWithheld(t, w, "none", "")
		})
	}
}

func TestApprovedStartReplayChargesOriginalActorAndPreservesSubject(t *testing.T) {
	p := &startPort{t: t, outcome: identity.CommitOutcomeCommitted}
	rate := &directStartRate{requestRate{configured: true}}
	c := startConfig(p)
	c.Rate = rate
	f, err := impersonationhttp.NewStartFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		w := serveStart(t, h, startRequest(startBody))
		var body struct{ ActorID, TargetID string }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.ActorID != "request-admin" || body.TargetID != "target-user" {
			t.Fatal("admitted Start changed original actor or target", w.Code)
		}
	}
	if rate.calls != 2 || rate.actor != "request-admin" || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" || p.calls != 2 {
		t.Fatal("approved Start replay did not charge the authenticated actor's shared budget")
	}
}

func TestApprovedStartDocumentDescribesAuditedQuotaDenial(t *testing.T) {
	f, err := impersonationhttp.NewStartFeature(startConfig(&startPort{t: t}))
	if err != nil {
		t.Fatal(err)
	}
	_, encoded, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Approved impersonation", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Headers map[string]struct {
					Schema struct{ Minimum, Maximum int }
				}
			}
		}
	}
	if json.Unmarshal(encoded.JSON(), &document) != nil {
		t.Fatal("invalid approved Start document")
	}
	header := document.Paths["/v1/impersonation/start"]["post"].Responses["429"].Headers["Retry-After"]
	if header.Schema.Minimum != 1 || header.Schema.Maximum != 60 {
		t.Fatal("approved Start quota response lost bounded retry delay")
	}
}
