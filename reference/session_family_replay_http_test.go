package reference

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const familyReplayTestPath = "/v1/session/refresh"

type familyReplayFixture struct {
	handler http.Handler
	checks  []sessionpg.FamilyReplayInput
	next    int
	cookie  string
}

func newFamilyReplayFixture(t *testing.T, result error) *familyReplayFixture {
	t.Helper()
	f := &familyReplayFixture{}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	f.cookie = attributes.Name
	network := identityhttp.NetworkConfig{
		Limits:               identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 2048, MaximumDecodedBytes: 2048, MaximumFields: 32, MaximumDepth: 4},
		MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}},
	}
	check := func(_ context.Context, input sessionpg.FamilyReplayInput) error {
		f.checks = append(f.checks, input)
		return result
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.next++
		w.WriteHeader(http.StatusUnauthorized)
	})
	f.handler, err = newSessionFamilyReplayHandler(network, cookie, []identityhttp.Origin{"https://tenant.example"}, familyReplayTestPath, check, next)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *familyReplayFixture) serve(t *testing.T, target, origin string, withCookie bool) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(`{"expectedVersion":1}`))
	r.RequestURI = r.URL.RequestURI() // As a server receives it, without scheme and host.
	r.Header.Set("Content-Type", "application/json")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if withCookie {
		r.AddCookie(&http.Cookie{Name: f.cookie, Value: strings.Repeat("A", 43)})
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func TestSessionFamilyReplayGuardRunsBeforeRefresh(t *testing.T) {
	f := newFamilyReplayFixture(t, nil)
	if w := f.serve(t, "https://tenant.example"+familyReplayTestPath, "https://tenant.example", true); w.Code != http.StatusUnauthorized || f.next != 1 {
		t.Fatal("selected replay did not reach the ordinary refresh denial", w.Code, f.next)
	}
	if len(f.checks) != 1 {
		t.Fatal("trusted HTTPS replay skipped the guard")
	}
	in := f.checks[0]
	if in.TenantID != "tenant-a" || in.CommandID == "" || string(in.LifecycleEventID) == string(in.CommandID) || in.CorrelationID != string(in.CommandID) {
		t.Fatal("guard input lost tenant or fresh command/event identity")
	}
	f.serve(t, "https://tenant.example"+familyReplayTestPath, "https://tenant.example", true)
	if len(f.checks) != 2 || f.checks[1].CommandID == in.CommandID || f.checks[1].LifecycleEventID == in.LifecycleEventID {
		t.Fatal("each request must be its own protective command")
	}
}

func TestSessionFamilyReplayGuardFailureAnswersUnavailableWithoutRotation(t *testing.T) {
	f := newFamilyReplayFixture(t, identity.UnavailableError{})
	w := f.serve(t, "https://tenant.example"+familyReplayTestPath, "https://tenant.example", true)
	if w.Code != http.StatusServiceUnavailable || f.next != 0 || len(f.checks) != 1 {
		t.Fatal("failing guard reached rotation or hid the outage", w.Code, f.next)
	}
	if w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 || !strings.Contains(w.Body.String(), `"error":"unavailable"`) {
		t.Fatal("guard outage response lost protection or set cookies")
	}
}

func TestSessionFamilyReplayGuardLostCASStillDenies(t *testing.T) {
	f := newFamilyReplayFixture(t, identity.ConflictError{})
	if w := f.serve(t, "https://tenant.example"+familyReplayTestPath, "https://tenant.example", true); w.Code != http.StatusUnauthorized || f.next != 1 {
		t.Fatal("already revoked family did not reach the ordinary denial", w.Code)
	}
}

func TestSessionFamilyReplayGuardSkipsUntrustedRequests(t *testing.T) {
	for name, request := range map[string]struct {
		target, origin string
		cookie         bool
	}{
		"untrusted origin": {"https://tenant.example" + familyReplayTestPath, "https://evil.example", true},
		"missing origin":   {"https://tenant.example" + familyReplayTestPath, "", true},
		"plain http":       {"http://tenant.example" + familyReplayTestPath, "http://tenant.example", true},
		"unknown host":     {"https://other.example" + familyReplayTestPath, "https://tenant.example", true},
		"other path":       {"https://tenant.example/v1/session/get", "https://tenant.example", true},
		"no cookie":        {"https://tenant.example" + familyReplayTestPath, "https://tenant.example", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFamilyReplayFixture(t, errors.New("guard must not run"))
			if w := f.serve(t, request.target, request.origin, request.cookie); len(f.checks) != 0 || f.next != 1 || w.Code != http.StatusUnauthorized {
				t.Fatal("untrusted request reached the guard", len(f.checks), w.Code)
			}
		})
	}
}
