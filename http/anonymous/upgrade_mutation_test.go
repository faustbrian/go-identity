package anonymoushttp_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	"github.com/faustbrian/go-identity/session"
)

func TestUpgradeConstructorAdmitsItsDurationBounds(t *testing.T) {
	for _, d := range []time.Duration{time.Millisecond, 30 * time.Second} {
		c, _, _, _ := upgradeFixture(t)
		c.MaximumDuration = d
		if h, err := anonymoushttp.NewUpgradeHandler(c); h == nil || err != nil {
			t.Fatal("an upgrade duration at its bound was refused", d, err)
		}
	}
}

func TestUpgradeRefusesEachQueryChannel(t *testing.T) {
	rows := map[string]func(*http.Request){
		"query":       func(r *http.Request) { r.URL.RawQuery = "a=b" },
		"empty query": func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":     func(r *http.Request) { r.Trailer = http.Header{"X-Late": {"1"}} },
	}
	for name, edit := range rows {
		c, owner, sources, request := upgradeFixture(t)
		r := request()
		edit(r)
		refusedBeforeOwners(t, name, serveUpgrade(t, c, r), 400, "invalid_request", owner, sources)
	}
}

func TestUpgradeRefusesAPublicHost(t *testing.T) {
	c, owner, sources, request := upgradeFixture(t)
	c.Network.PublicHosts = []string{"login.example"}
	r := request()
	r.Host = "login.example"
	refusedBeforeOwners(t, "public host", serveUpgrade(t, c, r), 421, "misdirected_request", owner, sources)
}

func TestUpgradeRefusesAnyButOneTargetSynchronizer(t *testing.T) {
	rows := map[string]func(*http.Request){
		// Two header spellings each hold one value, so the count is two.
		"two spellings": func(r *http.Request) {
			wire := r.Header.Get("X-Target-CSRF-Token")
			r.Header["x-target-csrf-token"] = []string{wire}
		},
		"malformed": func(r *http.Request) { r.Header.Set("X-Target-CSRF-Token", "not-a-synchronizer") },
	}
	for name, edit := range rows {
		c, owner, sources, request := upgradeFixture(t)
		r := request()
		edit(r)
		refusedBeforeOwners(t, name, serveUpgrade(t, c, r), 403, "origin_or_csrf_denied", owner, sources)
	}
}

// clockOnce answers later on read n alone and now on every other read.
func clockOnce(now time.Time, n int, later time.Time) func() time.Time {
	reads := 0
	return func() time.Time {
		reads++
		if reads == n {
			return later
		}
		return now
	}
}

func TestUpgradeRefusesEachExpiryOnItsOwn(t *testing.T) {
	// Reads: 1 decode device, 2 authenticate target, 3 admit target,
	// 4 admit device, 5 handle target, 6 handle device.
	rows := []struct {
		name   string
		read   int
		status int
		code   string
	}{
		{"target at authenticate", 2, 403, "denied"},
		{"target at admit", 3, 503, "unavailable"},
		{"device at admit", 4, 503, "unavailable"},
		{"target at handle", 5, 503, "unavailable"},
		{"device at handle", 6, 503, "unavailable"},
	}
	for _, row := range rows {
		c, owner, sources, request := upgradeFixture(t)
		now := c.Now()
		c.Now = clockOnce(now, row.read, now.Add(48*time.Hour))
		refusedBeforeOwners(t, row.name, serveUpgrade(t, c, request()), row.status, row.code, owner, sources)
	}
}

// fixedSubject answers every directory read with subject.
type fixedSubject struct {
	*upgradeSources
	subject anonymous.AnonymousSubject
}

func (s *fixedSubject) Read(context.Context, anonymous.SubjectQuery) (anonymous.AnonymousSubject, error) {
	s.reads++
	return s.subject, nil
}

func TestUpgradeRefusesEachForeignGuestField(t *testing.T) {
	now := func(c anonymoushttp.UpgradeConfig) time.Time { return c.Now().Truncate(time.Microsecond) }
	rows := []struct {
		name string
		spec func(time.Time) anonymous.SubjectSpec
	}{
		{"zero subject", nil},
		{"foreign tenant", func(at time.Time) anonymous.SubjectSpec {
			return anonymous.SubjectSpec{ID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant-b", UserID: "AgICAgICAgICAgICAgICAg", CreatedAt: at, ExpiresAt: at.Add(time.Hour), State: anonymous.StateActive, Version: 1, Cleanup: anonymous.CleanupDelete}
		}},
		{"foreign user", func(at time.Time) anonymous.SubjectSpec {
			return anonymous.SubjectSpec{ID: "AwMDAwMDAwMDAwMDAwMDAw", TenantID: "tenant-a", UserID: "AwMDAwMDAwMDAwMDAwMDAw", CreatedAt: at, ExpiresAt: at.Add(time.Hour), State: anonymous.StateActive, Version: 1, Cleanup: anonymous.CleanupDelete}
		}},
	}
	for _, row := range rows {
		c, owner, sources, request := upgradeFixture(t)
		fixed := &fixedSubject{upgradeSources: sources}
		if row.spec != nil {
			subject, err := anonymous.NewAnonymousSubject(row.spec(now(c)))
			if err != nil {
				t.Fatal(err)
			}
			fixed.subject = subject
		}
		c.Subjects = fixed
		got := serveUpgrade(t, c, request())
		if got.status != 403 || got.out.Error != "denied" || got.out.CommitOutcome != "none" || owner.calls != 0 || sources.reads != 1 || sources.proofs != 0 {
			t.Fatal("a foreign guest was not refused before the proof read", row.name, got.status, got.out, sources.reads, sources.proofs)
		}
	}
}

func TestUpgradeRefusesAnInvalidProofForTheRightSession(t *testing.T) {
	c, owner, sources, request := upgradeFixture(t)
	// The identifying fields still match; only the native request check
	// can refuse this proof.
	sources.proof.Proof.Action = "identity.other"
	got := serveUpgrade(t, c, request())
	if got.status != 403 || got.out.Error != "denied" || got.out.CommitOutcome != "none" || owner.calls != 0 || sources.proofs != 1 {
		t.Fatal("an invalid proof reached the owner", got.status, got.out)
	}
}

func TestUpgradeReportsUncommittedOutcomesWithoutError(t *testing.T) {
	rows := []struct {
		name    string
		outcome identity.CommitOutcome
		status  int
		code    string
		want    string
	}{
		{"not committed", identity.CommitOutcomeNotCommitted, 403, "denied", "not_committed"},
		{"conflict", identity.CommitOutcomeConflict, 409, "conflict", "conflict"},
	}
	for _, row := range rows {
		c, owner, _, request := upgradeFixture(t)
		owner.result.Outcome, owner.result.Replayed = row.outcome, false
		got := serveUpgrade(t, c, request())
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != row.want || owner.calls != 1 {
			t.Fatal("an uncommitted outcome without error was not reported exactly", row.name, got.status, got.out)
		}
	}
}

func TestUpgradeRefusesADenialWithOnlyARecovery(t *testing.T) {
	c, owner, _, request := upgradeFixture(t)
	owner.result.Preparation = identity.RecoveryQuery{}
	owner.result.Outcome, owner.result.Replayed, owner.err = identity.CommitOutcomeNotCommitted, false, identity.ForbiddenError{}
	got := serveUpgrade(t, c, request())
	if got.status != 403 || got.out.Error != "denied" || got.out.CommitOutcome != "not_committed" || got.out.Preparation != nil || got.out.Recovery == nil || owner.calls != 1 {
		t.Fatal("a denial naming only its recovery was not reported exactly", got.status, got.out)
	}
}

// freshUpgrade arms owner with a fresh committed session for the target in
// r, bent by bend, and the cookie the target policy expects.
func freshUpgrade(t *testing.T, c anonymoushttp.UpgradeConfig, owner *upgradeOwner, r *http.Request, bend func(*session.SessionSpec)) {
	t.Helper()
	var original session.GetResult
	for _, cookie := range r.Cookies() {
		if cookie.Name == "__Host-identity_session" {
			credential, err := session.ParseCredential(session.CredentialCookie, cookie.Value)
			if err != nil {
				t.Fatal(err)
			}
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
	spec.UserID, spec.Authentication, spec.Remember = target.UserID, target.Authentication, target.Remember
	if bend != nil {
		bend(&spec)
	}
	key, _ := session.NewCSRFKey(1, make([]byte, 32))
	state, err := fresh.CSRFToken.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Session.Session, err = session.NewSessionWithCSRF(spec, state); err != nil {
		t.Fatal("fresh session", spec.TenantID, spec.UserID, spec.Audience, err)
	}
	fresh.Session.CommandID = owner.result.Recovery.CommandID
	if fresh.Session.Cookie, err = c.TargetCookie.Attributes(spec.Remember, c.Now(), spec.IssuedAt.Add(spec.Remember.AbsoluteTTL())); err != nil {
		t.Fatal(err)
	}
	owner.result.Replayed = false
	owner.result.Session = fresh.Session
	owner.result.Session.DeliveryValidUntil = c.Now().Add(20 * time.Second)
	owner.result.CSRFToken = fresh.CSRFToken
}

func TestUpgradeDeliversOnlyTheExactFreshSession(t *testing.T) {
	c, owner, _, request := upgradeFixture(t)
	r := request()
	freshUpgrade(t, c, owner, r, nil)
	if got := serveUpgrade(t, c, r); got.status != 200 || !got.out.Upgraded || got.out.CommitOutcome != "committed" {
		t.Fatal("an exact fresh upgrade was not delivered", got.status, got.out)
	}
	// The session constructor ties user, tenant and audience to the
	// authentication proof, so only those are bent through the seam;
	// the rest come from a genuinely different owner result.
	for name, bend := range map[string]func(*session.SessionSpec){
		"other user":     func(s *session.SessionSpec) { s.UserID = "other-user" },
		"other tenant":   func(s *session.SessionSpec) { s.TenantID = "tenant-b" },
		"other audience": func(s *session.SessionSpec) { s.Audience = "other-service" },
	} {
		c, owner, _, request := upgradeFixture(t)
		r := request()
		freshUpgrade(t, c, owner, r, nil)
		anonymoushttp.OverrideIssuedSession(t, bend)
		got := serveUpgrade(t, c, r)
		if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "committed" || got.out.Upgraded || owner.calls != 1 {
			t.Fatal("a bent fresh upgrade was delivered", name, got.status, got.out)
		}
		anonymoushttp.OverrideIssuedSession(t, func(*session.SessionSpec) {})
	}
	for name, bend := range map[string]func(*session.SessionSpec){
		"other authentication": func(s *session.SessionSpec) { s.Authentication.CredentialVersion++ },
		"same session":         func(s *session.SessionSpec) { s.SessionID = "target-session" },
		"same family":          func(s *session.SessionSpec) { s.FamilyID = "target-family" },
	} {
		c, owner, _, request := upgradeFixture(t)
		r := request()
		freshUpgrade(t, c, owner, r, bend)
		got := serveUpgrade(t, c, r)
		if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "committed" || got.out.Upgraded || owner.calls != 1 {
			t.Fatal("a differently issued fresh upgrade was delivered", name, got.status, got.out)
		}
	}
	// The remember policy differs only in its choice.
	c, owner, _, request = upgradeFixture(t)
	r = request()
	freshUpgrade(t, c, owner, r, nil)
	anonymoushttp.OverrideIssuedSession(t, func(s *session.SessionSpec) {
		b, err := s.Remember.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		b.Choice = session.PersistentSession
		if s.Remember.Choice() == session.PersistentSession {
			b.Choice = session.BrowserSession
		}
		if s.Remember, err = session.NewRememberPolicy(b); err != nil {
			t.Fatal(err)
		}
	})
	if got := serveUpgrade(t, c, r); got.status != 503 || got.out.Error != "unavailable" || got.out.Upgraded {
		t.Fatal("a fresh upgrade with another remember policy was delivered", got.status, got.out)
	}
}

func TestUpgradeRefusesANullConflictList(t *testing.T) {
	// A null conflict list decodes to an empty list, so only the null
	// check refuses it.
	c, owner, sources, request := upgradeFixture(t)
	r := replaceBody(request(), `{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":null}`)
	refusedBeforeOwners(t, "null conflicts", serveUpgrade(t, c, r), 400, "invalid_request", owner, sources)
}
