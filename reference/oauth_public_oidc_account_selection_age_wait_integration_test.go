//go:build integration

package reference_test

import (
	"bytes"
	"context"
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
		p.expireInWork(t, ctx, schema, string(first.user), authenticatedAt.Add(3*time.Second), run)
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
	p.requireRetryCustody(t, ctx, schema, string(second.user))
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
