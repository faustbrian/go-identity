package anonymoushttp

import (
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// persistentGuestIssue is liveGuestIssue with a persistent remember policy,
// whose issued cookie carries a positive MaxAge and an expiry.
func persistentGuestIssue(t *testing.T, policy session.CookiePolicy, now time.Time) session.IssueResult {
	t.Helper()
	issue := liveGuestIssue(t, policy, now)
	spec, err := issue.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Remember, err = session.ResolveRememberPolicy(session.PersistentSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := policy.Attributes(spec.Remember, now, now.Add(spec.Remember.AbsoluteTTL()))
	if err != nil {
		t.Fatal(err)
	}
	return session.IssueResult{CommitOutcome: identity.CommitOutcomeCommitted, Session: record, Token: issue.Token, Cookie: cookie}
}

func TestSessionDeliveryJudgesEachIssuedCookieAttribute(t *testing.T) {
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_guest", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	deliver := func(issue session.IssueResult) (string, string, error) {
		spec, _ := issue.Session.Bindings()
		csrf, _ := session.NewCSRFToken()
		return sessionDelivery(policy, issue, spec, csrf, now)
	}
	for name, build := range map[string]func(*testing.T, session.CookiePolicy, time.Time) session.IssueResult{"browser": liveGuestIssue, "persistent": persistentGuestIssue} {
		if cookie, token, err := deliver(build(t, policy, now)); err != nil || cookie == "" || token == "" {
			t.Fatal("a valid issued cookie was refused", name, err)
		}
	}
	rows := []struct {
		name  string
		build func(*testing.T, session.CookiePolicy, time.Time) session.IssueResult
		bend  func(*http.Cookie)
	}{
		{"browser cookie with an expiry", liveGuestIssue, func(c *http.Cookie) { c.Expires = now.Add(time.Minute) }},
		{"browser cookie with a max age", liveGuestIssue, func(c *http.Cookie) { c.MaxAge = 60 }},
		{"persistent cookie without a max age", persistentGuestIssue, func(c *http.Cookie) { c.MaxAge = 0 }},
		{"persistent cookie with a negative max age", persistentGuestIssue, func(c *http.Cookie) { c.MaxAge = -1 }},
		{"persistent cookie without an expiry", persistentGuestIssue, func(c *http.Cookie) { c.Expires = time.Time{} }},
		{"persistent cookie outliving the session", persistentGuestIssue, func(c *http.Cookie) { c.Expires = now.Add(2 * time.Hour) }},
		{"partitioned", liveGuestIssue, func(c *http.Cookie) { c.Partitioned = true }},
		{"quoted", liveGuestIssue, func(c *http.Cookie) { c.Quoted = true }},
		{"raw expiry", liveGuestIssue, func(c *http.Cookie) { c.RawExpires = "Thu, 01 Jan 1970 00:00:00 GMT" }},
	}
	for _, row := range rows {
		issue := row.build(t, policy, now)
		row.bend(&issue.Cookie)
		if cookie, token, err := deliver(issue); !errors.Is(err, identityhttp.ErrUnavailable) || cookie != "" || token != "" {
			t.Fatal("an issued cookie bent from its policy was delivered", row.name, err)
		}
	}
}
