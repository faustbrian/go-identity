//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type referenceMFAContinuationScopeCommitFixture struct{ fault completionCommitFault }

func (p *referenceMFAContinuationScopeCommitFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	traced, err := database.Connect(bounded, database.Config{
		DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4,
		Configure: func(c *database.PoolConfig) error {
			// DescribeExec sends the selected UPDATE's SQL on every attempt,
			// including a retry after the first connection is discarded.
			c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
			c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := p.fault.dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &referenceMFAContinuationScopeCommitConn{completionCommitConn: conn.(*completionCommitConn)}, nil
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal("owned continuation-scope fault connection unavailable", err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := traced.Close(bounded); err != nil {
			t.Error("owned continuation-scope fault connection cleanup failed", err)
		}
	})
	return traced
}

type referenceMFAContinuationScopeCommitConn struct{ *completionCommitConn }

func (c *referenceMFAContinuationScopeCommitConn) Write(p []byte) (int, error) {
	if c.fault.armed.Load() && bytes.Contains(p, []byte("UPDATE identity_mfa.continuations\n SET original_scope=NULL")) {
		c.mutation.Store(true)
	}
	return c.completionCommitConn.Write(p)
}

func (p *referenceMFAContinuationScopeCommitFixture) prove(t *testing.T, ctx context.Context, f liveStores,
	worker *reference.UserAnonymizationMFAContinuationScopeWorker, scope kernel.UserAnonymizeCascadeScope,
	after mfa.ContinuationID, wantBefore, wantAfter []referenceMFAScopeCustody) {
	t.Helper()
	if worker == nil || len(wantBefore) != 2 || len(wantAfter) != len(wantBefore) {
		t.Fatal("commit witness requires the real worker and two original target challenges")
	}
	remaining := 0
	changed := 0
	for i, before := range wantBefore {
		if before.scope && before.continuation > after {
			remaining++
		}
		if before == wantAfter[i] {
			continue
		}
		expected := before
		expected.scope, expected.scopeMarker = false, true
		if !before.scope || before.scopeMarker || before.continuation <= after || wantAfter[i] != expected {
			t.Fatal("commit witness may change only the remaining original scope and its marker")
		}
		changed++
	}
	if remaining != 1 || changed != 1 {
		t.Fatal("commit witness requires exactly one remaining scope after the confirmed cursor")
	}
	observe := func(want []referenceMFAScopeCustody) {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if got := observeReferenceMFAScopeCustody(t, bounded, f, scope, scope.UserID); !slices.Equal(got, want) {
			t.Fatal("independent custody observation disagreed with the continuation-scope commit outcome")
		}
	}
	sweep := func() (mfapg.UserAnonymizeContinuationScopePageResult, error) {
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return worker.Sweep(bounded, scope, after, 1)
	}
	defer p.fault.armed.Store(false)
	observe(wantBefore)

	// The UPDATE has run when this connection closes, but COMMIT has not
	// reached PostgreSQL. Independent custody must still show the original.
	p.fault.beforeCommit = true
	p.fault.hit.Store(false)
	p.fault.armed.Store(true)
	failed, err := sweep()
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || failed != (mfapg.UserAnonymizeContinuationScopePageResult{}) || !p.fault.hit.Load() {
		t.Fatal("pre-commit disconnect exposed provisional continuation-scope progress", err)
	}
	observe(wantBefore)

	// The same UPDATE and real COMMIT now succeed, but their acknowledgement
	// is lost. No public cursor or count may claim that uncertain outcome.
	p.fault.beforeCommit = false
	p.fault.hit.Store(false)
	p.fault.armed.Store(true)
	unknown, err := sweep()
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || unknown != (mfapg.UserAnonymizeContinuationScopePageResult{}) || !p.fault.hit.Load() {
		t.Fatal("lost COMMIT acknowledgement exposed provisional continuation-scope progress", err)
	}
	observe(wantAfter)

	if retried, err := sweep(); err != nil || retried != (mfapg.UserAnonymizeContinuationScopePageResult{}) {
		t.Fatal("unchanged-cursor retry duplicated a durably erased continuation scope", err)
	}
	observe(wantAfter)
}
