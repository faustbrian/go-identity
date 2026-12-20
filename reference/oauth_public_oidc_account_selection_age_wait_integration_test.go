//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type referenceOIDCSelectedAgeWaitFixture struct {
	pool               *database.Pool
	ctx                context.Context
	armed              atomic.Bool
	grants             atomic.Uint32
	reached, proceed   chan struct{}
	grant              string
	continuationExpiry time.Time
	oldAttempt         []byte
}

type referenceSelectedAgeWaitConn struct {
	net.Conn
	witness *referenceOIDCSelectedAgeWaitFixture
}

func (c *referenceSelectedAgeWaitConn) Write(data []byte) (int, error) {
	p := c.witness
	if p.armed.Load() && bytes.Contains(data, []byte(".grants WHERE grant_id=$1")) && bytes.Contains(data, []byte("FOR UPDATE")) && p.grants.Add(1) == 2 {
		p.armed.Store(false)
		close(p.reached)
		select {
		case <-p.proceed:
		case <-p.ctx.Done():
		}
	}
	return c.Conn.Write(data)
}

func (p *referenceOIDCSelectedAgeWaitFixture) primary(t *testing.T, ctx context.Context, original *database.Pool) *database.Pool {
	t.Helper()
	p.pool, p.ctx = original, ctx
	p.reached, p.proceed = make(chan struct{}), make(chan struct{})
	pool, err := database.Connect(ctx, database.Config{DSN: original.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &referenceSelectedAgeWaitConn{Conn: conn, witness: p}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	return pool
}

func TestReferencePostgresPublicOIDCSelectedAgeWaitHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthSelectedAgeWait: new(referenceOIDCSelectedAgeWaitFixture)})
}

func (p *referenceOIDCSelectedAgeWaitFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string, fresh func(...string) ([]*http.Cookie, string), ready func() bool) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	first := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	const selectedProfile = "oidc-age-wait-selected"
	second := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, selectedProfile)
	if first.user == second.user || first.sessionID == second.sessionID {
		t.Fatal("deadline wait requires genuinely distinct A and B")
	}
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	authenticatedAt := referenceOIDCSessionAuthenticationTime(t, ctx, features, second.cookies, attrs.Name, cookies[0].Value)
	_, container := openReferenceAccountSetBrowser(t, ctx, &transport, base, origin, c.Session.Native.Validation.Audience, *c.HTTPPreAuth.AccountSetBootstrapKey)
	firstSlot, secondSlot, _ := enrollReferenceAccountSetBrowser(t, ctx, &transport, base, origin, container, first, second)
	schema := pgx.Identifier{c.OAuthPublicOIDC.Schema}.Sanitize()
	choice := &referenceOIDCAccountSelectionTrial{cookies: []*http.Cookie{container, firstSlot, secondSlot}, sessionID: second.sessionID, csrf: second.csrf, viewSlot: 2, authenticatedAt: authenticatedAt}
	choice.expireInProtectedWork = func(run func()) {
		var originalAttempt string
		if err := p.pool.Raw().QueryRow(ctx, `SELECT g.grant_id,a.expires_at,a.transition_command FROM `+schema+`.grants g JOIN `+schema+`.artifacts a ON a.grant_id=g.grant_id WHERE g.user_id=$1 AND g.version=1 AND a.kind=1 AND a.state='active'`, string(first.user)).Scan(&p.grant, &p.continuationExpiry, &originalAttempt); err != nil {
			t.Fatal(err)
		}
		p.oldAttempt, err = base64.RawURLEncoding.DecodeString(originalAttempt)
		if err != nil || len(p.oldAttempt) != 16 {
			t.Fatal("original continuation did not retain an exact native attempt")
		}
		blocker, err := p.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback(ctx)
		var blockerID uint32
		if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blockerID); err != nil {
			t.Fatal(err)
		}
		p.armed.Store(true)
		finished := make(chan struct{})
		go func() { defer close(finished); run() }()
		joined, released := false, false
		defer func() {
			if !released {
				close(p.proceed)
			}
			_ = blocker.Rollback(ctx)
			if !joined {
				<-finished
			}
		}()
		select {
		case <-p.reached:
		case <-ctx.Done():
			t.Fatal("Reference did not reach actual post-start Work")
		case <-finished:
			joined = true
			t.Fatal("Reference returned before actual post-start Work")
		}
		if _, err := blocker.Exec(ctx, `SELECT grant_id FROM `+schema+`.grants WHERE grant_id=$1 FOR UPDATE`, p.grant); err != nil {
			t.Fatal(err)
		}
		close(p.proceed)
		released = true
		deadline := authenticatedAt.Add(3 * time.Second)
		for {
			var waiting int
			if err := p.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))`, blockerID).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting > 0 {
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("Reference did not reach real grant-row wait before original B age expired")
			}
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				t.Fatal(ctx.Err())
			}
		}
		timer := time.NewTimer(time.Until(deadline.Add(time.Millisecond)))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatal(ctx.Err())
		}
		if err := blocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		<-finished
		joined = true
		if t.Failed() {
			return
		}
		var actualAttempt []byte
		if err := p.pool.Raw().QueryRow(ctx, `SELECT command_id FROM identity.commands WHERE purpose='identity.oauth-server.continue' AND command_id=$1 AND tenant_id=$2 AND state='aborted' AND terminal_class='reauthentication-required'`, p.oldAttempt, string(otpTenant)).Scan(&actualAttempt); err != nil || !bytes.Equal(actualAttempt, p.oldAttempt) {
			t.Fatal("Reference did not retain definitive NotCommitted/login_required for original A/B attempt", err)
		}
		var user string
		var version, codes int
		var expiry time.Time
		if err := p.pool.Raw().QueryRow(ctx, `SELECT g.user_id,g.version::integer,a.expires_at,(SELECT count(*) FROM `+schema+`.artifacts WHERE grant_id=$1 AND kind=2) FROM `+schema+`.grants g JOIN `+schema+`.artifacts a ON a.grant_id=g.grant_id WHERE g.grant_id=$1 AND a.kind=1`, p.grant).Scan(&user, &version, &expiry, &codes); err != nil || user != string(first.user) || version != 1 || codes != 0 || !expiry.Equal(p.continuationExpiry) {
			t.Fatal("post-wait denial changed original grant, code custody or deadline", err)
		}
	}
	choice.freshSession = func() ([]*http.Cookie, string) {
		cookies, csrf := fresh(selectedProfile + "@example.invalid")
		actual := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
		if actual.user != second.user || actual.sessionID == second.sessionID {
			t.Fatal("actual fresh B2 did not retain selected account")
		}
		return cookies, csrf
	}
	proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{Label: "selected-post-start-age", Redirect: referenceOIDCRedirect, Public: true, InitializeSigning: true, Prompt: "select_account", MaxAge: new(uint32(3)), AccountSelection: choice})
	var user string
	var version, grants, codes int
	var expiry, codeExpiry time.Time
	var currentAttempt string
	if err := p.pool.Raw().QueryRow(ctx, `SELECT g.user_id,g.version::integer,a.expires_at,a.transition_command,(SELECT count(*) FROM `+schema+`.grants WHERE grant_id=$1),(SELECT count(*) FROM `+schema+`.artifacts WHERE grant_id=$1 AND kind=2),(SELECT expires_at FROM `+schema+`.artifacts WHERE grant_id=$1 AND kind=2) FROM `+schema+`.grants g JOIN `+schema+`.artifacts a ON a.grant_id=g.grant_id WHERE g.grant_id=$1 AND a.kind=1`, p.grant).Scan(&user, &version, &expiry, &currentAttempt, &grants, &codes, &codeExpiry); err != nil || user != string(second.user) || version < 2 || grants != 1 || codes != 1 || !expiry.Equal(p.continuationExpiry) || codeExpiry.After(p.continuationExpiry) || currentAttempt == base64.RawURLEncoding.EncodeToString(p.oldAttempt) {
		t.Fatalf("genuine Reference B2 retry custody: selected=%t version=%d grants=%d codes=%d deadline_retained=%t code_bounded=%t old_attempt_reused=%t error=%v", user == string(second.user), version, grants, codes, expiry.Equal(p.continuationExpiry), !codeExpiry.After(p.continuationExpiry), currentAttempt == base64.RawURLEncoding.EncodeToString(p.oldAttempt), err)
	}
	if !ready() {
		t.Fatal("selected Reference lost readiness after exact durable age retry")
	}
	suffix, err := (kernel.OAuthReauthenticationMigrationSource{Base: kernel.MigrationSource{}, Version: 1701}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restore := func() {
		if _, err := p.pool.Raw().Exec(ctx, suffix[len(suffix)-1].UpSQL()); err != nil {
			t.Error("restore exact native terminal CHECK", err)
		}
	}
	// Retain the installed migration receipt but replace this one test-owned
	// CHECK with a permissive namesake. Readiness must inspect the real literal.
	if _, err := p.pool.Raw().Exec(ctx, `ALTER TABLE identity.commands DROP CONSTRAINT identity_command_terminal_shape, ADD CONSTRAINT identity_command_terminal_shape CHECK (true)`); err != nil {
		t.Fatal(err)
	}
	restored := false
	defer func() {
		if !restored {
			restore()
		}
	}()
	if ready() {
		t.Fatal("selected readiness accepted a recorded suffix without its actual terminal CHECK literal")
	}
	restore()
	restored = true
	if !ready() {
		t.Fatal("exact native terminal CHECK restoration did not restore readiness")
	}
}
