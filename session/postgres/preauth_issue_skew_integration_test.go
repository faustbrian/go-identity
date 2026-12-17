//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// aheadClock runs a fixed interval ahead of the system clock, so every
// application stamp is later than PostgreSQL's clock_timestamp().
type aheadClock struct {
	clock.Clock
	ahead time.Duration
}

func (c aheadClock) Now() time.Time { return time.Now().Add(c.ahead) }

// testPreAuthIssueAppClockAhead issues an original flow while the
// application clock runs 100ms ahead of the database. Issuance stamps the
// flow and audit on the application clock; nothing may order those stamps
// against database time.
func testPreAuthIssueAppClockAhead(t *testing.T, ctx context.Context, pool *database.Pool, base IssueExecutorConfig) {
	t.Helper()
	app := aheadClock{Clock: clock.System{}, ahead: 100 * time.Millisecond}
	config := PreAuthIssueExecutorConfig{Repository: base.Repository, Coordinator: base.Coordinator, Authorization: base.Authorization, Clock: app, ActorID: "preauth-service", Action: "identity.otp.signin", Origin: "https://identity.test", CallbackURL: "https://app.test/return", PolicyID: "login", PolicyVersion: 1, AuditRetentionVersion: 1}
	config.Coordinator.FinalAuthentication = nil
	executor, err := NewPreAuthIssueExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(7, raw[:])
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: config.ActorID, Action: config.Action, Origin: config.Origin, CallbackURL: config.CallbackURL, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, Clock: app, MaximumDuration: 2 * time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32, Cookie: cookie})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.Prepare(session.PreAuthPrepareInput{CommandID: id, TenantID: "issue", CorrelationID: "preauth-skew", Remember: remember})
	if err != nil {
		t.Fatal(err)
	}
	out, err := issuer.Issue(ctx, prepared)
	if err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted || out.Replayed {
		t.Fatal("issuance with the application clock ahead of the database", out.CommitOutcome, err)
	}
}
