package anonymoushttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	"github.com/faustbrian/go-identity/session"
)

// upgradeReply is one upgrade response with the headers a refusal must not
// carry checked before it is returned.
type upgradeReply struct {
	status int
	out    anonymoushttp.UpgradeResponse
	header http.Header
}

func serveUpgrade(t *testing.T, c anonymoushttp.UpgradeConfig, r *http.Request) upgradeReply {
	t.Helper()
	h, err := anonymoushttp.NewUpgradeHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out anonymoushttp.UpgradeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON upgrade response", w.Code, w.Body.String())
	}
	if w.Code != http.StatusOK && (len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" || out.Upgraded) {
		t.Fatal("a refused upgrade delivered credentials", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "target-password") {
		t.Fatal("an upgrade response was cacheable or leaked the credential")
	}
	return upgradeReply{w.Code, out, w.Header()}
}

// refused asserts an exact refusal that reached no protected owner.
func refusedBeforeOwners(t *testing.T, name string, got upgradeReply, status int, code string, owner *upgradeOwner, sources *upgradeSources) {
	t.Helper()
	if got.status != status || got.out.Error != code || got.out.CommitOutcome != "none" || got.out.Preparation != nil || got.out.Recovery != nil || owner.calls != 0 || sources.reads != 0 || sources.proofs != 0 {
		t.Fatal("upgrade was not refused exactly before its owners", name, got.status, got.out)
	}
}

func withoutCookie(r *http.Request, name string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != name {
			r.AddCookie(cookie)
		}
	}
}

func replaceCookie(r *http.Request, name, value string) {
	withoutCookie(r, name)
	r.AddCookie(&http.Cookie{Name: name, Value: value})
}

func TestUpgradeRefusesMalformedTransportExactly(t *testing.T) {
	body := func(text string) func(*http.Request) *http.Request {
		return func(r *http.Request) *http.Request { return replaceBody(r, text) }
	}
	valid := `"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[]`
	rows := []struct {
		name   string
		edit   func(*http.Request) *http.Request
		status int
		code   string
	}{
		{"path", func(r *http.Request) *http.Request { r.URL.Path += "/x"; return r }, 404, "not_found"},
		{"escaped path", func(r *http.Request) *http.Request { r.URL.RawPath = "/v1/anonymous/%75pgrade"; return r }, 404, "not_found"},
		{"method", func(r *http.Request) *http.Request { r.Method = http.MethodPut; return r }, 405, "method_not_allowed"},
		{"query", func(r *http.Request) *http.Request { r.URL.RawQuery = "a=b"; return r }, 400, "invalid_request"},
		{"trailer", func(r *http.Request) *http.Request { r.Trailer = http.Header{"X": {"y"}}; return r }, 400, "invalid_request"},
		{"unknown host", func(r *http.Request) *http.Request { r.Host = "other.example"; return r }, 421, "misdirected_request"},
		{"plain http", func(r *http.Request) *http.Request { r.TLS = nil; return r }, 400, "invalid_request"},
		{"guest not a session token", func(r *http.Request) *http.Request {
			replaceCookie(r, "__Host-identity_guest", strings.Repeat("A", 22))
			return r
		}, 400, "invalid_request"},
		{"target not a session token", func(r *http.Request) *http.Request {
			replaceCookie(r, "__Host-identity_session", strings.Repeat("A", 22))
			return r
		}, 400, "invalid_request"},
		{"missing device", func(r *http.Request) *http.Request { withoutCookie(r, "__Host-identity_device"); return r }, 400, "invalid_request"},
		{"forged device", func(r *http.Request) *http.Request {
			replaceCookie(r, "__Host-identity_device", strings.Repeat("A", 43))
			return r
		}, 403, "denied"},
		{"malformed body", body(`{`), 400, "invalid_request"},
		{"too few fields", body(`{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ"}`), 400, "invalid_request"},
		{"null field", body(`{"guestID":null,"expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[]}`), 400, "invalid_request"},
		{"zero version", body(`{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":0,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[]}`), 400, "invalid_request"},
		{"max version", body(`{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":18446744073709551615,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[]}`), 400, "invalid_request"},
		{"short proof", body(`{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"short","conflicts":[]}`), 400, "invalid_request"},
		{"malformed guest", body(`{"guestID":"not a subject","expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[]}`), 400, "invalid_request"},
		{"unknown conflict field", body(`{` + strings.Replace(valid, `"conflicts":[]`, `"conflicts":[{"field":"profile.avatar","disposition":"keep_target"}]`, 1) + `}`), 400, "invalid_request"},
		{"duplicate conflict", body(`{` + strings.Replace(valid, `"conflicts":[]`, `"conflicts":[{"field":"identifier.email","disposition":"keep_target"},{"field":"identifier.email","disposition":"keep_target"}]`, 1) + `}`), 400, "invalid_request"},
		{"five conflicts", body(`{` + strings.Replace(valid, `"conflicts":[]`, `"conflicts":[{},{},{},{},{}]`, 1) + `}`), 400, "invalid_request"},
	}
	for _, row := range rows {
		c, owner, sources, request := upgradeFixture(t)
		got := serveUpgrade(t, c, row.edit(request()))
		refusedBeforeOwners(t, row.name, got, row.status, row.code, owner, sources)
		if row.status == 405 && got.header.Get("Allow") != http.MethodPost {
			t.Fatal("method refusal lost Allow")
		}
	}
}

func TestUpgradeConstructorRefusesIncompleteConfiguration(t *testing.T) {
	flow, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	device, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	for name, edit := range map[string]func(*anonymoushttp.UpgradeConfig){
		"service":          func(c *anonymoushttp.UpgradeConfig) { c.Service = nil },
		"sessions":         func(c *anonymoushttp.UpgradeConfig) { c.Sessions = nil },
		"proofs":           func(c *anonymoushttp.UpgradeConfig) { c.Proofs = nil },
		"subjects":         func(c *anonymoushttp.UpgradeConfig) { c.Subjects = nil },
		"rate":             func(c *anonymoushttp.UpgradeConfig) { c.Rate = nil },
		"clock":            func(c *anonymoushttp.UpgradeConfig) { c.Now = nil },
		"policy":           func(c *anonymoushttp.UpgradeConfig) { c.PolicyRevision = 0 },
		"audience":         func(c *anonymoushttp.UpgradeConfig) { c.Audience = "" },
		"short duration":   func(c *anonymoushttp.UpgradeConfig) { c.MaximumDuration = 0 },
		"long duration":    func(c *anonymoushttp.UpgradeConfig) { c.MaximumDuration = time.Minute },
		"guest cookie":     func(c *anonymoushttp.UpgradeConfig) { c.GuestCookie = session.CookiePolicy{} },
		"guest as flow":    func(c *anonymoushttp.UpgradeConfig) { c.GuestCookie = flow },
		"guest as device":  func(c *anonymoushttp.UpgradeConfig) { c.GuestCookie = device },
		"target cookie":    func(c *anonymoushttp.UpgradeConfig) { c.TargetCookie = session.CookiePolicy{} },
		"target as guest":  func(c *anonymoushttp.UpgradeConfig) { c.TargetCookie = c.GuestCookie },
		"target as flow":   func(c *anonymoushttp.UpgradeConfig) { c.TargetCookie = flow },
		"target as device": func(c *anonymoushttp.UpgradeConfig) { c.TargetCookie = device },
		"device config":    func(c *anonymoushttp.UpgradeConfig) { c.Device = session.BrowserDeviceConfig{} },
		"network":          func(c *anonymoushttp.UpgradeConfig) { c.Network.TenantHosts = nil },
		"origin":           func(c *anonymoushttp.UpgradeConfig) { c.Origin = "" },
	} {
		c, _, _, _ := upgradeFixture(t)
		edit(&c)
		if h, err := anonymoushttp.NewUpgradeHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete upgrade configuration was accepted", name, err)
		}
	}
}

// failingSessions builds a session service over an observer that answers
// every lookup with observe.
func failingSessions(t *testing.T, c anonymoushttp.UpgradeConfig, observe func(session.SessionLookup) (session.SessionObservation, error)) *session.SessionService {
	t.Helper()
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewSessionService(observed(func(_ context.Context, q session.SessionLookup) (session.SessionObservation, error) {
		return observe(q)
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: c.Audience, Clock: instant(c.Now), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

func TestUpgradeRefusesAnUnprovenTargetSession(t *testing.T) {
	rows := []struct {
		name   string
		edit   func(*anonymoushttp.UpgradeConfig)
		status int
		code   string
	}{
		{"session outage", func(c *anonymoushttp.UpgradeConfig) {
			c.Sessions = failingSessions(t, *c, func(session.SessionLookup) (session.SessionObservation, error) {
				return session.SessionObservation{}, errors.New("outage")
			})
		}, 503, "unavailable"},
		{"other audience", func(c *anonymoushttp.UpgradeConfig) { c.Audience = "other-service" }, 403, "denied"},
		{"inactive session", func(c *anonymoushttp.UpgradeConfig) {
			c.Sessions = failingSessions(t, *c, func(session.SessionLookup) (session.SessionObservation, error) {
				return session.SessionObservation{}, nil
			})
		}, 403, "denied"},
	}
	for _, row := range rows {
		c, owner, sources, request := upgradeFixture(t)
		row.edit(&c)
		got := serveUpgrade(t, c, request())
		refusedBeforeOwners(t, row.name, got, row.status, row.code, owner, sources)
	}
}

// clockAfter answers now for the first n reads and later afterwards.
func clockAfter(now time.Time, n int, later time.Time) func() time.Time {
	reads := 0
	return func() time.Time {
		reads++
		if reads > n {
			return later
		}
		return now
	}
}

func TestUpgradeRechecksTheTargetAndDeviceAtAdmitAndHandle(t *testing.T) {
	// Decode reads the clock once (device), Authenticate once (target),
	// Admit twice and Handle twice before any owner.
	for name, reads := range map[string]int{"admit": 2, "handle": 4} {
		c, owner, sources, request := upgradeFixture(t)
		now := c.Now()
		c.Now = clockAfter(now, reads, now.Add(48*time.Hour))
		got := serveUpgrade(t, c, request())
		refusedBeforeOwners(t, name, got, 503, "unavailable", owner, sources)
	}
}

// splitSources answers the directory and the proof source independently.
type splitSources struct {
	*upgradeSources
	subjectErr, proofErr error
}

func (s *splitSources) Read(ctx context.Context, q anonymous.SubjectQuery) (anonymous.AnonymousSubject, error) {
	if s.subjectErr != nil {
		s.reads++
		return anonymous.AnonymousSubject{}, s.subjectErr
	}
	return s.upgradeSources.Read(ctx, q)
}

func (s *splitSources) Reauthentication(ctx context.Context, id auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	if s.proofErr != nil {
		s.proofs++
		return auth.SignedReauthenticationRecord{}, s.proofErr
	}
	return s.upgradeSources.Reauthentication(ctx, id)
}

func TestUpgradeRefusesAnUnprovenGuestOrProof(t *testing.T) {
	rows := []struct {
		name   string
		edit   func(*splitSources, *http.Request) *http.Request
		status int
		code   string
		reads  int
		proofs int
	}{
		{"absent guest", func(s *splitSources, r *http.Request) *http.Request {
			s.subjectErr = anonymous.ErrSubjectAbsent
			return r
		}, 403, "denied", 1, 0},
		{"forbidden guest", func(s *splitSources, r *http.Request) *http.Request {
			s.subjectErr = identity.ForbiddenError{}
			return r
		}, 403, "denied", 1, 0},
		{"directory outage", func(s *splitSources, r *http.Request) *http.Request { s.subjectErr = errors.New("outage"); return r }, 503, "unavailable", 1, 0},
		{"stale guest version", func(s *splitSources, r *http.Request) *http.Request {
			return replaceBody(r, `{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":2,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[]}`)
		}, 403, "denied", 1, 0},
		{"unknown proof", func(s *splitSources, r *http.Request) *http.Request {
			return replaceBody(r, `{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"AgICAgICAgICAgICAgICAg","conflicts":[]}`)
		}, 403, "denied", 1, 1},
		{"proof outage", func(s *splitSources, r *http.Request) *http.Request { s.proofErr = errors.New("outage"); return r }, 503, "unavailable", 1, 1},
		{"proof for another audience", func(s *splitSources, r *http.Request) *http.Request {
			s.proof.Proof.Proof.Audience = "other-service"
			return r
		}, 403, "denied", 1, 1},
		{"proof for another session version", func(s *splitSources, r *http.Request) *http.Request {
			s.proof.Proof.SessionVersion++
			return r
		}, 403, "denied", 1, 1},
	}
	for _, row := range rows {
		c, owner, sources, request := upgradeFixture(t)
		split := &splitSources{upgradeSources: sources}
		c.Subjects, c.Proofs = split, split
		got := serveUpgrade(t, c, row.edit(split, request()))
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != "none" || got.out.Preparation != nil || owner.calls != 0 || sources.reads != row.reads || sources.proofs != row.proofs {
			t.Fatal("an unproven guest or proof was not refused exactly", row.name, got.status, got.out, sources.reads, sources.proofs)
		}
	}
}

func TestUpgradeReportsNativeOutcomesExactly(t *testing.T) {
	rows := []struct {
		name    string
		edit    func(*upgradeOwner)
		status  int
		code    string
		outcome string
		retry   string
	}{
		{"denied", func(o *upgradeOwner) {
			o.result.Outcome, o.result.Replayed, o.err = identity.CommitOutcomeNotCommitted, false, identity.ForbiddenError{}
		}, 403, "denied", "not_committed", ""},
		{"conflict", func(o *upgradeOwner) {
			o.result.Outcome, o.result.Replayed, o.err = identity.CommitOutcomeConflict, false, identity.ConflictError{}
		}, 409, "conflict", "conflict", ""},
		{"in progress error", func(o *upgradeOwner) {
			o.result.Outcome, o.result.Replayed, o.err = identity.CommitOutcomeInProgress, false, identity.InProgressError{RetryAfter: 1500 * time.Millisecond}
		}, 409, "in_progress", "in_progress", "2"},
		{"in progress outcome", func(o *upgradeOwner) {
			o.result.Outcome, o.result.Replayed, o.result.RetryAfter = identity.CommitOutcomeInProgress, false, 3*time.Second
		}, 409, "in_progress", "in_progress", "3"},
		{"unknown", func(o *upgradeOwner) {
			o.result.Outcome, o.result.Replayed, o.err = identity.CommitOutcomeUnknown, false, identity.UnknownCommitError{CommandID: o.result.Preparation.CommandID}
		}, 503, "unavailable", "unknown", ""},
	}
	for _, row := range rows {
		c, owner, _, request := upgradeFixture(t)
		row.edit(owner)
		got := serveUpgrade(t, c, request())
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != row.outcome || got.header.Get("Retry-After") != row.retry || got.out.Preparation == nil || got.out.Recovery == nil || owner.calls != 1 {
			t.Fatal("a native upgrade outcome was not reported exactly", row.name, got.status, got.out, got.header.Get("Retry-After"))
		}
	}
}

func TestUpgradeRefusesNativeHistoryItCannotProve(t *testing.T) {
	rows := []struct {
		name string
		edit func(*upgradeOwner)
		prep bool
		rec  bool
	}{
		{"missing preparation", func(o *upgradeOwner) { o.result.Preparation = identity.RecoveryQuery{} }, false, true},
		{"foreign recovery", func(o *upgradeOwner) { o.result.Recovery.TenantID = "tenant-b" }, true, false},
		{"one command for both", func(o *upgradeOwner) { o.result.Recovery.CommandID = o.result.Preparation.CommandID }, true, true},
	}
	for _, row := range rows {
		c, owner, _, request := upgradeFixture(t)
		row.edit(owner)
		got := serveUpgrade(t, c, request())
		if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "committed" || (got.out.Preparation != nil) != row.prep || (got.out.Recovery != nil) != row.rec || owner.calls != 1 {
			t.Fatal("unprovable native history was not refused exactly", row.name, got.status, got.out)
		}
	}
}

func TestUpgradeCancelledAtCommitIsUnavailable(t *testing.T) {
	c, owner, _, request := upgradeFixture(t)
	r := request()
	ctx, cancel := context.WithCancel(r.Context())
	t.Cleanup(cancel)
	owner.onUpgrade = cancel
	got := serveUpgrade(t, c, r.WithContext(ctx))
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "committed" || !got.out.Replayed || owner.calls != 1 {
		t.Fatal("an upgrade cancelled at commit was not unavailable", got.status, got.out)
	}
}

func TestUpgradeRefusesAFreshSessionItCannotDeliver(t *testing.T) {
	c, owner, sources, request := upgradeFixture(t)
	r := request()
	var original session.GetResult
	for _, cookie := range r.Cookies() {
		if cookie.Name == "__Host-identity_session" {
			token, _ := session.ParseToken(cookie.Value)
			credential, _ := session.NewCredential(session.CredentialCookie, token)
			var err error
			if original, err = c.Sessions.Get(t.Context(), session.GetRequest{TenantID: "tenant-a", Credential: credential}); err != nil {
				t.Fatal(err)
			}
		}
	}
	target, _ := original.Session.Bindings()
	signin, _, _ := signinFixture(t)
	signin.Now = c.Now
	fresh := freshGuestResult(t, signin)
	spec, _ := fresh.Session.Session.Bindings()
	spec.UserID, spec.Authentication = target.UserID, target.Authentication
	key, _ := session.NewCSRFKey(1, make([]byte, 32))
	state, err := fresh.CSRFToken.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Session.Session, err = session.NewSessionWithCSRF(spec, state); err != nil {
		t.Fatal(err)
	}
	fresh.Session.CommandID = owner.result.Recovery.CommandID
	if fresh.Session.Cookie, err = c.TargetCookie.Attributes(spec.Remember, c.Now(), spec.IssuedAt.Add(spec.Remember.AbsoluteTTL())); err != nil {
		t.Fatal(err)
	}
	// The issued cookie names another cookie than the target policy, so the
	// session cannot be delivered under it.
	fresh.Session.Cookie.Name = "__Host-identity_other"
	owner.result.Replayed = false
	owner.result.Session = fresh.Session
	owner.result.Session.DeliveryValidUntil = c.Now().Add(20 * time.Second)
	owner.result.CSRFToken = fresh.CSRFToken
	got := serveUpgrade(t, c, r)
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "committed" || got.out.Upgraded || owner.calls != 1 || sources.proofs != 1 {
		t.Fatal("an undeliverable fresh upgrade was not refused exactly", got.status, got.out)
	}
}
