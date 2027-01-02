package sessionhttp_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ratelimit "github.com/faustbrian/go-rate-limit/v2"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// selfListScript lets a row choose how the owner drives admission.
type selfListScript struct {
	calls  int
	admit  func(context.Context, func(context.Context, identity.UserID) error) error
	result session.AdmittedListResult
	err    error
}

func (s *selfListScript) ListWithAdmission(ctx context.Context, _ session.ListRequest, admit func(context.Context, identity.UserID) error) (session.AdmittedListResult, error) {
	s.calls++
	if err := s.admit(ctx, admit); err != nil {
		return session.AdmittedListResult{}, err
	}
	return s.result, s.err
}

func selfListCursor(marker string) string {
	return base64.RawURLEncoding.EncodeToString(append(append([]byte{1}, make([]byte, 32)...), []byte(marker)...))
}

func TestSelfSessionListRefusesEachAdmissionAndOwnerFailure(t *testing.T) {
	admitAs := func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
		return admit(ctx, "user-a")
	}
	for _, tc := range []struct {
		name   string
		script func(*selfListScript, context.CancelFunc)
		closed bool
		status int
		body   string
	}{
		{"owner skips admission", func(s *selfListScript, _ context.CancelFunc) {
			s.admit = func(context.Context, func(context.Context, identity.UserID) error) error { return nil }
		}, false, 503, `{"error":"unavailable"}`},
		{"admission with a foreign subject", func(s *selfListScript, _ context.CancelFunc) {
			s.admit = func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
				_ = admit(ctx, "bad subject")
				return nil
			}
		}, false, 503, `{"error":"unavailable"}`},
		{"admission without a deadline", func(s *selfListScript, _ context.CancelFunc) {
			s.admit = func(_ context.Context, admit func(context.Context, identity.UserID) error) error {
				_ = admit(context.Background(), "user-a")
				return nil
			}
		}, false, 503, `{"error":"unavailable"}`},
		{"limiter closed", func(s *selfListScript, _ context.CancelFunc) { s.admit = admitAs }, true, 503, `{"error":"unavailable"}`},
		{"owner error after admission", func(s *selfListScript, _ context.CancelFunc) {
			s.admit, s.err = admitAs, errors.New("private list diagnostic")
		}, false, 503, `{"error":"unavailable"}`},
		{"owner reports the session gone", func(s *selfListScript, _ context.CancelFunc) {
			s.admit, s.err = admitAs, session.ErrUnauthenticated
		}, false, 401, `{"error":"unauthenticated"}`},
		{"request cancelled during owner", func(s *selfListScript, cancel context.CancelFunc) {
			s.admit = func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
				err := admit(ctx, "user-a")
				cancel()
				return err
			}
		}, false, 503, `{"error":"unavailable"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, owner, c := m38SelfListConfig(t)
			s := &selfListScript{result: owner.result}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tc.script(s, cancel)
			c.Native = s
			h := m38SelfListHandler(t, c)
			if tc.closed {
				c.Rate.Close()
			}
			w := m38SelfListServe(t, f, h, m38SelfListRequest(f, "limit=1").WithContext(ctx))
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != tc.body || s.calls != 1 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, s.calls, w.Body.String())
			}
		})
	}
}

func TestSelfSessionListRefusesRouteAndQueryShape(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
		body   string
		allow  string
	}{
		{"other path", func(r *http.Request) { r.URL.Path = "/v1/session/lists" }, 404, `{"error":"not_found"}`, ""},
		{"other method", func(r *http.Request) { r.Method = http.MethodPost }, 405, `{"error":"method_not_allowed"}`, http.MethodGet},
		{"empty cursor", func(r *http.Request) { r.URL.RawQuery = "limit=1&cursor=" }, 400, `{"error":"invalid_request"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c := m38SelfListConfig(t)
			r := m38SelfListRequest(f, "limit=1")
			tc.mutate(r)
			r.RequestURI = r.URL.RequestURI()
			w := m38SelfListServe(t, f, m38SelfListHandler(t, c), r)
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != tc.body || w.Header().Get("Allow") != tc.allow || p.calls != 0 || f.calls.Load() != 0 {
				t.Fatalf("status=%d allow=%q calls=%d body=%s", w.Code, w.Header().Get("Allow"), p.calls, w.Body.String())
			}
		})
	}
}

// A native page that breaks the list contract is withheld instead of being
// partly projected.
func TestSelfSessionListWithholdsInconsistentNativePage(t *testing.T) {
	device := func(id string, current, inactive bool) session.Device {
		now := time.Date(2026, 10, 8, 21, 0, 0, 0, time.UTC)
		return session.Device{SessionID: id, Label: "<browser>", LastSeenAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Current: current, Inactive: inactive}
	}
	// Positive control: a page built by the same helpers is served, so each
	// row below is refused by its own defect and not by a broken helper.
	f, p, c := m38SelfListConfig(t)
	p.result.Sessions, p.result.NextCursor = []session.Device{device("session-a", false, false)}, selfListCursor("session-a")
	if w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, "limit=1")); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"nextCursor":"`+selfListCursor("session-a")+`"`) {
		t.Fatalf("helper-built page was refused: status=%d body=%s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		name     string
		query    string
		sessions []session.Device
		next     string
	}{
		{"nil page", "limit=1", nil, ""},
		{"page over the limit", "limit=1", []session.Device{device("session-a", false, false), device("session-b", false, false)}, ""},
		{"inactive row not requested", "limit=2", []session.Device{device("session-a", false, true)}, ""},
		{"current row inactive", "limit=2&includeInactive=true", []session.Device{device("session-a", true, true)}, ""},
		{"two current rows", "limit=2", []session.Device{device("session-a", true, false), device("session-b", true, false)}, ""},
		{"unordered rows", "limit=2", []session.Device{device("session-b", false, false), device("session-a", false, false)}, ""},
		{"malformed next cursor", "limit=1", []session.Device{device("session-a", false, false)}, "not-a-cursor"},
		{"next cursor behind the page", "limit=1", []session.Device{device("session-b", false, false)}, selfListCursor("session-a")},
		{"next cursor in another scope", "limit=1&cursor=" + selfListCursor("session-0"), []session.Device{device("session-a", false, false)},
			base64.RawURLEncoding.EncodeToString(append(append([]byte{1}, make([]byte, 31)...), append([]byte{1}, []byte("session-a")...)...))},
		{"short inactive page with cursor", "limit=2&includeInactive=true", []session.Device{device("session-a", false, false)}, selfListCursor("session-a")},
		{"full page cursor past last row", "limit=1", []session.Device{device("session-a", false, false)}, selfListCursor("session-b")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c := m38SelfListConfig(t)
			p.result.Sessions, p.result.NextCursor = tc.sessions, tc.next
			w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, tc.query))
			if w.Code != http.StatusServiceUnavailable || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"unavailable"}` || p.calls != 1 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, p.calls, w.Body.String())
			}
		})
	}
}

func TestSelfSessionListConstructionRefusesInvalidOwners(t *testing.T) {
	f, _, valid := m38SelfListConfig(t)
	if w := m38SelfListServe(t, f, m38SelfListHandler(t, valid), m38SelfListRequest(f, "limit=1")); w.Code != http.StatusOK {
		t.Fatal("unmutated self list configuration did not serve", w.Code)
	}
	for name, mutate := range map[string]func(*sessionhttp.SelfSessionListConfig){
		"no owner":       func(c *sessionhttp.SelfSessionListConfig) { c.Native = nil },
		"invalid cookie": func(c *sessionhttp.SelfSessionListConfig) { c.OriginalCookieName = "bad name" },
		"no limiter":     func(c *sessionhttp.SelfSessionListConfig) { c.Rate = nil },
		"no clock":       func(c *sessionhttp.SelfSessionListConfig) { c.Now = nil },
		"no tenant": func(c *sessionhttp.SelfSessionListConfig) {
			c.Network.TenantHosts = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, c := m38SelfListConfig(t)
			mutate(&c)
			if _, err := sessionhttp.NewSelfSessionListOperation(c); err == nil {
				t.Fatal("invalid self list configuration constructed an operation")
			}
		})
	}
}

// A session cookie that does not parse as a session token is a malformed
// request, refused before the owner reads anything.
func TestSelfSessionListRefusesAnUnparsableSessionCookie(t *testing.T) {
	f, owner, c := m38SelfListConfig(t)
	r := m38SelfListRequest(f, "limit=1")
	r.Header.Del("Cookie")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 42)})
	w := m38SelfListServe(t, f, m38SelfListHandler(t, c), r)
	if w.Code != http.StatusBadRequest || owner.calls != 0 {
		t.Fatal("an unparsable session cookie reached the owner", w.Code, w.Body.String(), owner.calls)
	}
}

// unavailableShared is a strict rate backend that is always unavailable, so
// the safe-rate limiter admits through its process-local emergency budget.
type unavailableShared struct{}

func (unavailableShared) Name() string { return "unavailable-shared" }
func (unavailableShared) Admit(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, ratelimit.ErrUnavailable
}
func (unavailableShared) AdmitStrict(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, ratelimit.ErrUnavailable
}

// A limit whose retry is not a whole number of seconds advertises the next
// whole second, never a shorter wait. The degraded emergency budget refills
// one request every 3s, so half a second after it empties the retry is 2.5s.
func TestSelfSessionListRoundsAFractionalRetryUp(t *testing.T) {
	f, owner, c := m38SelfListConfig(t)
	start := f.config.Now()
	var now atomic.Int64
	now.Store(start.UnixNano())
	limiter, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: unavailableShared{}, Namespace: "self-list-retry",
		Now: func() time.Time { return time.Unix(0, now.Load()).UTC() }, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil },
		MaximumDuration: time.Second, EmergencyMaximumKeys: 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { limiter.Close() })
	c.Rate = limiter
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := network.Resolve(m38SelfListRequest(f, "limit=1"))
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if out, err := limiter.Admit(t.Context(), facts, "identity.session.get", ""); err != nil || !out.Allowed {
			t.Fatal("could not spend the emergency budget", err)
		}
	}
	now.Add(int64(500 * time.Millisecond))
	w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, "limit=1"))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "3" || owner.calls != 1 || strings.Contains(w.Body.String(), "sessions") {
		t.Fatal("a fractional retry was not rounded up", w.Code, w.Header().Get("Retry-After"), owner.calls, w.Body.String())
	}
}

// A request that ends between the idempotency-key check and the query parse
// is refused as unavailable before the owner reads anything.
func TestSelfSessionListRefusesARequestEndedBeforeItsQueryParse(t *testing.T) {
	f, owner, c := m38SelfListConfig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	t.Cleanup(sessionhttp.SetSelfSessionListQueryStep(cancel))
	r := m38SelfListRequest(f, "limit=1").WithContext(ctx)
	w := m38SelfListServe(t, f, m38SelfListHandler(t, c), r)
	if w.Code != http.StatusServiceUnavailable || owner.calls != 0 {
		t.Fatal("a request ended before its query parse reached the owner", w.Code, w.Body.String(), owner.calls)
	}
}
