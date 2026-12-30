//go:build integration

package anonymouspostgres_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// claimReadFault makes one kernel read fail once as a statement error on a
// live connection, as a lock or statement timeout does. The mapping already
// exists then, so the command may have committed on an earlier attempt.
// The replacement has the statement's length, which keeps the protocol frame
// valid; the server refuses it and any transaction rolls back cleanly.
type claimReadFault struct {
	hit                    atomic.Bool
	seen                   atomic.Int32
	skip                   int32
	statement, replacement []byte
}

// claimLockFault fails the command-claim lock read of execution.
func claimLockFault() *claimReadFault {
	return &claimReadFault{statement: []byte(`WHERE command_id=$1 FOR UPDATE`), replacement: []byte(`WHERE command_id=$1 FOR UPDATX`)}
}

// observationFault fails the retained command observation of recovery.
func observationFault() *claimReadFault {
	return &claimReadFault{statement: []byte(`LEFT JOIN identity.commands j`), replacement: []byte(`LEFT JOIN identity.commandX j`)}
}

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
	if bytes.Contains(p, c.fault.statement) && c.fault.seen.Add(1) > c.fault.skip && c.fault.hit.CompareAndSwap(false, true) {
		return c.Conn.Write(bytes.Replace(p, c.fault.statement, c.fault.replacement, 1))
	}
	return c.Conn.Write(p)
}

func TestNativeAnonymousUpgradeReplayClaimReadFailureStaysUnknown(t *testing.T) {
	j := newNativeUpgradeJourney(t)
	committed, err := j.service.Upgrade(j.f.ctx, j.request)
	if err != nil || committed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("upgrade did not commit", err, committed.Outcome)
	}
	fault := claimLockFault()
	service := faultedUpgradeService(t, j, fault)
	out, err := service.Upgrade(j.f.ctx, j.request)
	var unknown identity.UnknownCommitError
	if !fault.hit.Load() || out.Outcome != identity.CommitOutcomeUnknown || !errors.As(err, &unknown) || unknown.CommandID != committed.Preparation.CommandID ||
		out.Preparation != committed.Preparation || out.Recovery != committed.Recovery || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("a failed claim read after a committed upgrade claimed no outcome", fault.hit.Load(), out.Outcome, err)
	}
}

// faultedUpgradeService is j's upgrade service on a pool whose connections
// carry fault.
func faultedUpgradeService(t *testing.T, j nativeUpgradeJourney, fault *claimReadFault) *anonymouspg.UpgradeService {
	t.Helper()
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
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	service, err := anonymouspg.NewUpgradeService(pool, j.config, j.f.keys)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestNativeAnonymousUpgradeRecoveryReadFailureStaysUnknown(t *testing.T) {
	// Row 0 fails the request preparation's observation read and row 1 the
	// preparation command's; the final command's receipt read keeps its
	// own zero guard.
	for skip := range int32(2) {
		t.Run(fmt.Sprint(skip), func(t *testing.T) {
			j := newNativeUpgradeJourney(t)
			committed, err := j.service.Upgrade(j.f.ctx, j.request)
			if err != nil || committed.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("upgrade did not commit", err, committed.Outcome)
			}
			fault := observationFault()
			fault.skip = skip
			out, err := faultedUpgradeService(t, j, fault).RecoverUpgrade(j.f.ctx, j.recovery(committed))
			if !fault.hit.Load() || out.Outcome != identity.CommitOutcomeUnknown || err == nil || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
				t.Fatal("a failed recovery read of a committed upgrade claimed no outcome", fault.hit.Load(), out.Outcome, err)
			}
		})
	}
}
