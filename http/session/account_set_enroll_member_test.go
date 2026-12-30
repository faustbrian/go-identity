package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// An existing member enrolls a joining session into a persisted container:
// the transport reads the container, binds the caller's own slot cookie and
// session, and delivers the joined slot only after the native commit. Every
// refused read, foreign or missing caller slot and elapsed container is
// refused before the native enrollment runs.
func TestAccountSetEnrollmentByMemberBindsCallerSlot(t *testing.T) {
	fixture := newFixture(t, session.CredentialCookie)
	browser, marker := newAccountSetCookie(t)
	spec, err := fixture.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	scope := accountSetBrowserScope()
	scope.ContainerID = browser.ContainerID
	spec.Audience, spec.Authentication.Proof.Audience = scope.Audience, scope.Audience
	joined, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	member := session.SessionSetMember{SessionID: "member-session", UserID: "member-user", FamilyID: "member-family", Slot: 1}
	before, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience,
		ContainerID: scope.ContainerID, Version: 1, ActiveSessionID: member.SessionID, Members: []session.SessionSetMember{member}})
	if err != nil {
		t.Fatal(err)
	}
	after, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience,
		ContainerID: scope.ContainerID, Version: 2, ActiveSessionID: member.SessionID,
		Members: []session.SessionSetMember{member, {SessionID: spec.SessionID, UserID: spec.UserID, FamilyID: spec.FamilyID, Slot: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	memberToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	memberWire, err := memberToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	reveal := func() string {
		t.Helper()
		token, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	joiningSync, currentSync := reveal(), reveal()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	backend := &transferDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "account-enroll-member-test", Key: [32]byte{2}, Now: fixture.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	key := accountSetBootstrapKey(t)
	memberDigest, err := memberToken.Digest(key, string(scope.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	expires := fixture.config.Now().Add(time.Minute)
	confirmed := sessionhttp.AccountSetEnrollmentResult{Set: after, Session: joined, ExpiresAt: expires, Receipt: identity.CommandResult{
		Binding: identity.CommandBinding{CommandID: command, TenantID: scope.TenantID, ActorID: identity.ActorID(member.UserID), UserID: spec.UserID,
			OperationID: "identity.session.container-enroll", RecordID: scope.ContainerID},
		Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{BeforeVersion: 1, AfterVersion: 2},
	}}
	readSet, readExpires := before, expires
	var readErr error
	var calls int
	op, err := sessionhttp.NewAccountSetEnrollmentOperation(sessionhttp.AccountSetEnrollmentConfig{
		Network: fixture.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience, BootstrapKey: key,
		SessionCookie: fixture.config.Cookie, Rate: rate, Now: fixture.config.Now, MaximumDuration: time.Second,
		ReadContainer: func(_ context.Context, got session.SessionSetScope, credential session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			if got != scope || credential == (session.SessionSetCredential{}) {
				t.Fatal("container read lost the browser scope or credential")
			}
			return readSet, readExpires, readErr
		},
		Enroll: func(_ context.Context, in sessionhttp.AccountSetEnrollmentInput) (sessionhttp.AccountSetEnrollmentResult, error) {
			calls++
			current, digestErr := in.Current.Credential.Digest(key, string(scope.TenantID))
			sync, syncErr := in.CurrentCSRF.Reveal()
			if in.ExpectedSetVersion != 1 || in.ExpectedCurrentSessionID != member.SessionID || in.Current.TenantID != scope.TenantID ||
				digestErr != nil || current != memberDigest || syncErr != nil || sync != currentSync || in.ExpectedJoiningSessionID != spec.SessionID {
				t.Fatal("member enrollment did not bind the caller's slot session and synchronizer")
			}
			return confirmed, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(slot string, memberCookie bool) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/session/container/enroll",
			strings.NewReader(`{"joiningSessionID":"`+spec.SessionID+`","expectedSetVersion":1}`))
		r.RequestURI = r.URL.RequestURI()
		r.Header.Set("Origin", scope.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "browser-member-enrollment-key")
		r.Header.Set("X-CSRF-Token", joiningSync)
		r.Header.Set("X-Account-Set-Caller-Slot", slot)
		r.Header.Set("X-Account-Set-Current-CSRF", currentSync)
		r.AddCookie(&marker)
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: fixture.wire})
		if memberCookie {
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: memberWire})
		}
		return r
	}
	serve := func(r *http.Request) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, r)
		var result map[string]any
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || strings.Contains(w.Body.String(), memberWire) || strings.Contains(w.Body.String(), fixture.wire) {
			t.Fatal("member enrollment response was unreadable or leaked custody", w.Code)
		}
		return w, result
	}
	for _, c := range []struct {
		name   string
		setup  func()
		r      *http.Request
		status int
		code   string
	}{
		{"container read refused", func() { readErr = session.ErrSessionSetForbidden }, request("1", true), http.StatusForbidden, "enrollment_denied"},
		{"container read unavailable", func() { readErr = errors.New("storage down") }, request("1", true), http.StatusServiceUnavailable, "unavailable"},
		{"foreign container scope", func() {
			foreign, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience,
				ContainerID: "foreign-container", Version: 1, ActiveSessionID: member.SessionID, Members: []session.SessionSetMember{member}})
			if err != nil {
				t.Fatal(err)
			}
			readSet = foreign
		}, request("1", true), http.StatusServiceUnavailable, "unavailable"},
		{"elapsed container", func() { readExpires = fixture.config.Now() }, request("1", true), http.StatusServiceUnavailable, "unavailable"},
		{"caller slot not a member", nil, request("2", true), http.StatusForbidden, "enrollment_denied"},
		{"caller slot cookie absent", nil, request("1", false), http.StatusForbidden, "enrollment_denied"},
		{"caller slot cookie malformed", nil, func() *http.Request {
			r := request("1", false)
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: "not-a-token"})
			return r
		}(), http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(c.name, func(t *testing.T) {
			readSet, readExpires, readErr = before, expires, nil
			if c.setup != nil {
				c.setup()
			}
			w, result := serve(c.r)
			if w.Code != c.status || result["error"] != c.code || result["commitOutcome"] != "none" || calls != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatal("refused member enrollment reached native authority or delivered custody", w.Code, result["error"])
			}
		})
	}
	readSet, readExpires, readErr = before, expires, nil
	w, result := serve(request("1", true))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || calls != 1 || result["setVersion"] != float64(2) || result["cookieSlot"] != float64(2) || result["sessionID"] != spec.SessionID ||
		len(cookies) != 1 || cookies[0].Name != "__Host-identity-account-slot-2" || cookies[0].Value != fixture.wire {
		t.Fatal("member enrollment did not deliver only the joined slot", w.Code, result)
	}
}
