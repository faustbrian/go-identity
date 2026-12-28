package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type transferredGetFixture struct {
	*fixture
	child     string
	clock     int
	built     func()
	reads     int
	readErr   error
	childRead session.SessionObservation
}

// newTransferredGetFixture links a child session to the fixture's source
// session for https://target.example and returns the child's bearer token.
func newTransferredGetFixture(t *testing.T) *transferredGetFixture {
	t.Helper()
	f := &transferredGetFixture{fixture: newFixture(t, session.CredentialCookie)}
	f.config.Network.TenantHosts = append(f.config.Network.TenantHosts, identityhttp.TenantHost{Host: "target.example", TenantID: "tenant-a"})
	target, err := session.NewSessionTransferTarget("https://target.example", "identity-service", session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.DigestForTransfer(key, "tenant-a", target)
	if err != nil {
		t.Fatal(err)
	}
	now := f.config.Now()
	child, err := session.PlanTransferredSession(f.observation.Session, session.TransferredSessionPlan{
		Target: target, SessionID: "session-child", AuthorityScopeKey: "session:tenant-a:session-child", Lookup: digest,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := child.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	f.childRead = session.SessionObservation{Active: true, Session: child, Current: spec.Authority, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}
	f.child, err = token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := session.NewTransferredSessionService(f.config.Sessions, target, targetObservation(func(context.Context, session.TransferredSessionLookup) (session.TransferredSessionObservation, error) {
		f.reads++
		if f.readErr != nil {
			return session.TransferredSessionObservation{}, f.readErr
		}
		return session.TransferredSessionObservation{Source: f.observation, Child: f.childRead}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	f.config.Transferred = &sessionhttp.TransferredGetSelection{Origin: "https://target.example", Sessions: selected}
	return f
}

func (f *transferredGetFixture) request() *http.Request {
	r := request(f.fixture, false)
	r.Host = "target.example"
	r.Header.Set("Authorization", "Bearer "+f.child)
	return r
}

func (f *transferredGetFixture) serve(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := sessionhttp.NewGetHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if f.built != nil {
		f.built()
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("transferred read issued a cookie")
	}
	return w
}

// A target-bound child credential reads the child session, never the source.
func TestTransferredGetProjectsAuthenticatedChild(t *testing.T) {
	f := newTransferredGetFixture(t)
	w := f.serve(t, f.request())
	body := strings.TrimSuffix(w.Body.String(), "\n")
	want := `{"authenticated":true,"principal":{"tenantID":"tenant-a","userID":"user-a"},"session":{"id":"session-child","issuedAt":"2026-10-08T20:58:00Z","lastActivityAt":"2026-10-08T20:58:00Z","expiresAt":"2026-10-08T21:28:00Z","absoluteExpiresAt":"2026-10-08T21:58:00Z"},"needsRefresh":false}`
	if w.Code != http.StatusOK || body != want || f.reads != 1 || f.calls.Load() != 0 {
		t.Fatalf("status=%d reads=%d source=%d body=%s", w.Code, f.reads, f.calls.Load(), w.Body.String())
	}
}

// elapseAfter moves the handler clock a minute ahead after its first n reads,
// past the child's original acceptance window, counting reads in f.clock.
func elapseAfter(f *transferredGetFixture, n int) {
	start := f.config.Now()
	f.config.Now = func() time.Time {
		f.clock++
		if f.clock > n {
			return start.Add(time.Minute)
		}
		return start
	}
}

// Exhausting the target read budget answers 429 with a whole-second hint.
func TestTransferredGetRateLimitIsReportedWithRetryAfter(t *testing.T) {
	f := newTransferredGetFixture(t)
	h, err := sessionhttp.NewGetHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, f.request())
		if w.Code == http.StatusOK {
			continue
		}
		if w.Code != http.StatusTooManyRequests || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"rate_limited"}` || !wholeSecondRetry(w.Header().Get("Retry-After")) || f.reads != i+1 || i == 0 {
			t.Fatalf("request %d: status=%d retry=%q reads=%d body=%s", i, w.Code, w.Header().Get("Retry-After"), f.reads, w.Body.String())
		}
		return
	}
	t.Fatal("target read budget never ran out")
}

func TestTransferredGetRefusesEveryFailureWithoutFallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, *transferredGetFixture, *http.Request)
		status int
		body   string
		allow  string
		reads  int
		clock  int
	}{
		{"wrong method", func(_ *testing.T, _ *transferredGetFixture, r *http.Request) { r.Method = http.MethodPost }, 405, `{"error":"method_not_allowed"}`, http.MethodGet, 0, -1},
		{"query", func(_ *testing.T, _ *transferredGetFixture, r *http.Request) { r.URL.RawQuery = "a=b" }, 400, `{"error":"invalid_request"}`, "", 0, -1},
		{"reader unavailable", func(_ *testing.T, f *transferredGetFixture, _ *http.Request) {
			f.readErr = errors.New("private transfer diagnostic")
		}, 503, `{"error":"unavailable"}`, "", 1, -1},
		{"no credential", func(_ *testing.T, _ *transferredGetFixture, r *http.Request) { r.Header.Del("Authorization") }, 200, `{"authenticated":false,"needsRefresh":false}`, "", 0, -1},
		{"acceptance elapsed at read", func(_ *testing.T, f *transferredGetFixture, _ *http.Request) { elapseAfter(f, 0) }, 503, `{"error":"unavailable"}`, "", 1, 1},
		{"acceptance elapsed before projection", func(_ *testing.T, f *transferredGetFixture, _ *http.Request) { elapseAfter(f, 1) }, 503, `{"error":"unavailable"}`, "", 1, 2},
		{"acceptance elapsed before delivery", func(_ *testing.T, f *transferredGetFixture, _ *http.Request) { elapseAfter(f, 2) }, 503, `{"error":"unavailable"}`, "", 1, 3},
		{"limiter closed", func(_ *testing.T, f *transferredGetFixture, _ *http.Request) {
			f.built = func() { f.config.Rate.Close() }
		}, 503, `{"error":"unavailable"}`, "", 1, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTransferredGetFixture(t)
			r := f.request()
			tc.mutate(t, f, r)
			r.RequestURI = r.URL.RequestURI()
			w := f.serve(t, r)
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != tc.body || w.Header().Get("Allow") != tc.allow || f.reads != tc.reads || f.calls.Load() != 0 || tc.clock >= 0 && f.clock != tc.clock {
				t.Fatalf("status=%d allow=%q reads=%d source=%d clock=%d body=%s", w.Code, w.Header().Get("Allow"), f.reads, f.calls.Load(), f.clock, w.Body.String())
			}
		})
	}
}

func TestTransferredGetConstructionRefusesInvalidSelection(t *testing.T) {
	valid := newTransferredGetFixture(t)
	if w := valid.serve(t, valid.request()); w.Code != http.StatusOK {
		t.Fatal("unmutated transferred selection did not serve", w.Code)
	}
	for name, selection := range map[string]func(*transferredGetFixture) sessionhttp.TransferredGetSelection{
		"no reader": func(f *transferredGetFixture) sessionhttp.TransferredGetSelection {
			return sessionhttp.TransferredGetSelection{Origin: "https://target.example"}
		},
		"insecure origin": func(f *transferredGetFixture) sessionhttp.TransferredGetSelection {
			s := *f.config.Transferred
			s.Origin = "http://target.example"
			return s
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTransferredGetFixture(t)
			s := selection(f)
			f.config.Transferred = &s
			if h, err := sessionhttp.NewGetHandler(f.config); err == nil || h != nil {
				t.Fatal("invalid transferred selection constructed a handler", err)
			}
		})
	}
}

// wholeSecondRetry reports whether a Retry-After value is a whole number of
// seconds within the one-minute admission contract.
func wholeSecondRetry(value string) bool {
	seconds, err := strconv.Atoi(value)
	return err == nil && seconds >= 1 && seconds <= 60 && strconv.Itoa(seconds) == value
}
