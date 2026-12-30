//go:build integration

package anonymouspostgres_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// claimReadFault makes the kernel's command-claim lock read fail once as a
// statement error on a live connection, as a lock or statement timeout
// does. The mapping already exists then, so the command may have
// committed on an earlier attempt.
type claimReadFault struct{ hit atomic.Bool }

func (f *claimReadFault) dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &claimReadConn{Conn: c, fault: f}, nil
}

type claimReadConn struct {
	net.Conn
	fault *claimReadFault
}

func (c *claimReadConn) Write(p []byte) (int, error) {
	statement := []byte(`FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`)
	if bytes.Contains(p, statement) && c.fault.hit.CompareAndSwap(false, true) {
		// The same length keeps the protocol frame valid; the server
		// refuses the statement and the transaction rolls back cleanly.
		return c.Conn.Write(bytes.Replace(p, statement, []byte(`FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATX`), 1))
	}
	return c.Conn.Write(p)
}

func TestNativeAnonymousUpgradeReplayClaimReadFailureStaysUnknown(t *testing.T) {
	j := newNativeUpgradeJourney(t)
	committed, err := j.service.Upgrade(j.f.ctx, j.request)
	if err != nil || committed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("upgrade did not commit", err, committed.Outcome)
	}
	fault := &claimReadFault{}
	pool, err := database.Connect(j.f.ctx, database.Config{DSN: j.f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = j.f.pool.Raw().Config().ConnConfig.Database
		c.ConnConfig.DialFunc = fault.dial
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(j.f.ctx, pool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	defer func() {
		ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	service, err := anonymouspg.NewUpgradeService(pool, j.config, j.f.keys)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.Upgrade(j.f.ctx, j.request)
	var unknown identity.UnknownCommitError
	if !fault.hit.Load() || out.Outcome != identity.CommitOutcomeUnknown || !errors.As(err, &unknown) || unknown.CommandID != committed.Preparation.CommandID ||
		out.Preparation != committed.Preparation || out.Recovery != committed.Recovery || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("a failed claim read after a committed upgrade claimed no outcome", fault.hit.Load(), out.Outcome, err)
	}
}
