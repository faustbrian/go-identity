package passkeyhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const deliveredCommand = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAw")

type issuedSessionSpec struct {
	command identity.CommandID
	proof   auth.Proof
	tenant  identity.TenantID
	issued  time.Time
	csrfFor session.CSRFBinding
	noCSRF  bool
}

// passkeyIssue builds a committed passkey session issuance whose every field
// delivery checks matches, unless the spec mutates it.
func passkeyIssue(t *testing.T, policy session.CookiePolicy, now time.Time, mutate func(*issuedSessionSpec)) (session.IssueResult, session.CSRFToken) {
	t.Helper()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	spec := issuedSessionSpec{
		proof:   auth.Proof{ID: auth.ProofID(deliveredCommand), Tenant: "tenant-a", Subject: "user-a", Method: "passkey", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)},
		tenant:  "tenant-a",
		issued:  now.Add(-time.Second),
		csrfFor: session.CSRFBinding{TenantID: "tenant-a", SessionID: "session-a", SessionVersion: 1},
	}
	spec.command = deliveredCommand
	if mutate != nil {
		mutate(&spec)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, _ := token.Digest(key, string(spec.tenant))
	csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
	csrf, _ := session.NewCSRFToken()
	sessionSpec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: spec.tenant, UserID: "user-a", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: spec.issued, LastActivityAt: spec.issued, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: spec.proof, ProofVersion: 1, CredentialID: "passkey-a", CredentialVersion: 1}}
	var record session.Session
	if spec.noCSRF {
		record, err = session.NewSession(sessionSpec)
	} else {
		state, derr := csrf.Digest(csrfKey, spec.csrfFor)
		if derr != nil {
			t.Fatal(derr)
		}
		record, err = session.NewSessionWithCSRF(sessionSpec, state)
	}
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := policy.Attributes(remember, now, spec.issued.Add(remember.AbsoluteTTL()))
	if err != nil {
		t.Fatal(err)
	}
	return session.IssueResult{CommandID: spec.command, CommitOutcome: identity.CommitOutcomeCommitted, Session: record, Token: token, Cookie: cookie}, csrf
}

func deliverForTest(t *testing.T, policy session.CookiePolicy, now time.Time, issued session.IssueResult, csrf session.CSRFToken, signup bool) (*httptest.ResponseRecorder, *delivery) {
	t.Helper()
	return deliverAt(t, policy, func() time.Time { return now }, issued, csrf, signup)
}

func deliverAt(t *testing.T, policy session.CookiePolicy, now func() time.Time, issued session.IssueResult, csrf session.CSRFToken, signup bool) (*httptest.ResponseRecorder, *delivery) {
	t.Helper()
	d := &delivery{}
	r := httptest.NewRequestWithContext(context.WithValue(t.Context(), deliveryKey{}, d), http.MethodPost, "/", nil)
	w := httptest.NewRecorder()
	c := authenticationDelivery{tenant: "tenant-a", command: deliveredCommand, audience: "identity", cookie: policy, now: now, fresh: func() bool { return true }}
	deliverPasskeySession(w, r, c, issued, csrf, true, signup)
	return w, d
}

// Only the committed fresh passkey issuance of this command, for this tenant
// and audience, whose proof, CSRF binding, remember policy and cookie all
// match, is delivered with its cookie and synchronizer token.
func TestDeliverPasskeySessionRefusesEveryUnprovenIssuance(t *testing.T) {
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	for _, signup := range []bool{false, true} {
		issued, csrf := passkeyIssue(t, policy, now, nil)
		w, d := deliverForTest(t, policy, now, issued, csrf, signup)
		var out map[string]any
		if w.Code != http.StatusOK || d.cookie == "" || d.csrf == "" || json.Unmarshal(d.payload, &out) != nil || out["signedIn"] != true || out["counterRisk"] != true || (out["registered"] == true) != signup {
			t.Fatal("a proven passkey issuance was not delivered", signup, w.Code, string(d.payload))
		}
		if !d.valid() {
			t.Fatal("a proven issuance was not valid for delivery")
		}
	}
	// Delivery validity is rechecked when the response is finally written:
	// an expired proof or a lapsed remember policy withdraws it.
	for name, later := range map[string]time.Duration{"expired proof": 2 * time.Minute, "lapsed remember": 0} {
		issued, csrf := passkeyIssue(t, policy, now, nil)
		clock := now
		_, d := deliverAt(t, policy, func() time.Time { return clock }, issued, csrf, false)
		if d.payload == nil {
			t.Fatal("a proven issuance was not delivered", name)
		}
		if later == 0 {
			d2 := *d
			clock = now.Add(31 * time.Minute)
			if d2.valid() {
				t.Fatal("a lapsed issuance stayed valid", name)
			}
			continue
		}
		clock = now.Add(later)
		if d.valid() {
			t.Fatal("an expired issuance stayed valid", name)
		}
	}
	for name, tc := range map[string]struct {
		spec   func(*issuedSessionSpec)
		result func(*session.IssueResult, *session.CSRFToken)
	}{
		"uncommitted":   {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.CommitOutcome = identity.CommitOutcomeUnknown }},
		"replayed":      {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Replayed = true }},
		"other command": {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.CommandID = "AAAAAAAAAAAAAAAAAAAABA" }},
		"no session":    {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Session = session.Session{} }},
		"other tenant": {spec: func(s *issuedSessionSpec) {
			s.tenant, s.proof.Tenant, s.csrfFor.TenantID = "tenant-b", "tenant-b", "tenant-b"
		}},
		"other method":  {spec: func(s *issuedSessionSpec) { s.proof.Method = "password" }},
		"other proof":   {spec: func(s *issuedSessionSpec) { s.proof.ID = "AAAAAAAAAAAAAAAAAAAABA" }},
		"other purpose": {spec: func(s *issuedSessionSpec) { s.proof.Purpose = "identity.password.verify" }},
		"expired proof": {spec: func(s *issuedSessionSpec) {
			s.proof.IssuedAt, s.proof.ExpiresAt = now.Add(-time.Minute), now.Add(-time.Second)
		}},
		"no csrf state": {spec: func(s *issuedSessionSpec) { s.noCSRF = true }},
		"stale remember": {spec: func(s *issuedSessionSpec) {
			s.issued, s.proof.IssuedAt = now.Add(-31*time.Minute), now.Add(-31*time.Minute)
		}},
		"other cookie name":         {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.Name = "__Host-other" }},
		"cookie domain":             {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.Domain = "tenant.example" }},
		"insecure cookie":           {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.Secure = false }},
		"script cookie":             {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.HttpOnly = false }},
		"other same-site":           {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.SameSite = http.SameSiteNoneMode }},
		"partitioned cookie":        {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.Partitioned = true }},
		"quoted cookie":             {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.Quoted = true }},
		"raw expiry":                {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.RawExpires = "x" }},
		"persistent browser cookie": {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Cookie.MaxAge = 60 }},
		"no csrf token":             {result: func(_ *session.IssueResult, c *session.CSRFToken) { *c = session.CSRFToken{} }},
		"no session token":          {result: func(r *session.IssueResult, _ *session.CSRFToken) { r.Token = session.Token{} }},
	} {
		t.Run(name, func(t *testing.T) {
			issued, csrf := passkeyIssue(t, policy, now, tc.spec)
			if tc.result != nil {
				tc.result(&issued, &csrf)
			}
			w, d := deliverForTest(t, policy, now, issued, csrf, false)
			if w.Code == http.StatusOK || d.payload != nil || d.cookie != "" || d.csrf != "" {
				t.Fatal("an unproven passkey issuance was delivered", w.Code, string(d.payload))
			}
		})
	}
}

// The issued-session refusals that session construction already enforces are
// pinned directly over bindings, so each clause has its own row.
func TestPasskeyIssueRefusalsNeedEveryClause(t *testing.T) {
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	c := authenticationDelivery{tenant: "tenant-a", command: deliveredCommand, audience: "identity"}
	good := session.SessionSpec{SessionID: "session-a", TenantID: "tenant-a", UserID: "user-a", Audience: "identity", Version: 1, IssuedAt: now.Add(-time.Second), Authentication: session.AuthenticationMetadata{Proof: auth.Proof{ID: auth.ProofID(deliveredCommand), Tenant: "tenant-a", Subject: "user-a", Method: "passkey", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}}}
	if !c.ownsPasskeyIssue(good) || !c.currentPasskeyIssue(good, now) || !synchronizerBoundTo(session.CSRFBinding{TenantID: "tenant-a", SessionID: "session-a", SessionVersion: 1}, good) {
		t.Fatal("a proven issuance was refused")
	}
	for name, mutate := range map[string]func(*session.SessionSpec){
		"other tenant":         func(s *session.SessionSpec) { s.TenantID = "tenant-b" },
		"other audience":       func(s *session.SessionSpec) { s.Audience = "other" },
		"other method":         func(s *session.SessionSpec) { s.Authentication.Proof.Method = "password" },
		"other proof":          func(s *session.SessionSpec) { s.Authentication.Proof.ID = "AAAAAAAAAAAAAAAAAAAABA" },
		"proof other tenant":   func(s *session.SessionSpec) { s.Authentication.Proof.Tenant = "tenant-b" },
		"proof other subject":  func(s *session.SessionSpec) { s.Authentication.Proof.Subject = "user-b" },
		"other purpose":        func(s *session.SessionSpec) { s.Authentication.Proof.Purpose = "identity.password.verify" },
		"proof other audience": func(s *session.SessionSpec) { s.Authentication.Proof.Audience = "other" },
	} {
		spec := good
		mutate(&spec)
		if c.ownsPasskeyIssue(spec) {
			t.Fatal("a foreign issuance was owned", name)
		}
	}
	future := good
	future.IssuedAt = now.Add(time.Second)
	expired := good
	expired.Authentication.Proof.ExpiresAt = now
	otherUser := good
	otherUser.UserID = "user-b"
	for name, spec := range map[string]session.SessionSpec{"issued in future": future, "expired proof": expired, "proof for other user": otherUser} {
		if c.currentPasskeyIssue(spec, now) {
			t.Fatal("a stale issuance was current", name)
		}
	}
	for name, binding := range map[string]session.CSRFBinding{
		"other tenant":  {TenantID: "tenant-b", SessionID: "session-a", SessionVersion: 1},
		"other session": {TenantID: "tenant-a", SessionID: "session-b", SessionVersion: 1},
		"other version": {TenantID: "tenant-a", SessionID: "session-a", SessionVersion: 2},
	} {
		if synchronizerBoundTo(binding, good) {
			t.Fatal("a foreign synchronizer was bound", name)
		}
	}
}
