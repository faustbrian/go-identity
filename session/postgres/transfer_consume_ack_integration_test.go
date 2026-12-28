//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	kernel "github.com/faustbrian/go-identity/postgres"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Like reference's completionCommitFault, this loses a successful COMMIT
// acknowledgement after PostgreSQL commits, without retaining SQL values.
type transferCommitAckFault struct {
	address   string
	statement string
	hit       atomic.Bool
}

func newTransferAckFaultPool(t *testing.T, ctx context.Context, pool *database.Pool) (*database.Pool, *transferCommitAckFault) {
	t.Helper()
	return newSessionMutationAckFaultPool(t, ctx, pool, `INSERT INTO "session_store".session_transfer_links(`)
}

func newSessionMutationAckFaultPool(t *testing.T, ctx context.Context, pool *database.Pool, statement string) (*database.Pool, *transferCommitAckFault) {
	t.Helper()
	config := pool.Raw().Config().ConnConfig.Copy()
	if config.Host != "127.0.0.1" || !strings.HasPrefix(config.Database, "session_revoke_") || config.TLSConfig != nil {
		t.Fatal("transfer acknowledgement fault requires a disposable plaintext loopback session database")
	}
	fault := &transferCommitAckFault{address: net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))), statement: statement}
	faultPool, err := database.Connect(ctx, database.Config{DSN: config.ConnString(), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		// ConnString retains the original DSN, not the fixture's database override.
		c.ConnConfig = config.Copy()
		c.ConnConfig.Fallbacks = nil
		c.ConnConfig.DialFunc = fault.dial
		// Send the selected SQL on every execution rather than a cached name.
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		return nil
	}})
	if err != nil {
		t.Fatal("transfer acknowledgement fault pool unavailable")
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := faultPool.Close(cleanup); err != nil {
			t.Error("transfer acknowledgement fault pool cleanup failed")
		}
	})
	return faultPool, fault
}

func (f *transferCommitAckFault) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if address != f.address || network != "tcp" && network != "tcp4" {
		return nil, errors.New("transfer acknowledgement fault only dials its disposable loopback database")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &transferCommitAckConn{Conn: conn, fault: f}, nil
}

type transferCommitAckConn struct {
	net.Conn
	fault    *transferCommitAckFault
	mutation atomic.Bool
	pending  []byte // The sole pgx reader owns bounded backend-frame tracking.
}

func testTransferConsumeLostAcknowledgement(t *testing.T, ctx context.Context, pool *database.Pool, generator *TransferGenerator, fixture m38TransferGenerationSourceFixture) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("m38-native-transfer-ack-generate"))
	if err != nil {
		t.Fatal(err)
	}
	network := netip.MustParseAddr("192.0.2.33")
	generated, err := generator.Generate(ctx, TransferGenerateRequest{Source: fixture.SourceRequest, CSRF: fixture.SourceCSRF,
		Origin: generator.config.SourceOrigin, TargetFlowID: fixture.TargetBinding.ID, RequestKey: key, Network: network})
	if err != nil || generated.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original transfer proof must commit first", err)
	}
	faultPool, fault := newTransferAckFaultPool(t, ctx, pool)
	faultGenerator, err := NewTransferGenerator(faultPool, generator.config)
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := NewTransferConsumer(faultGenerator, []session.DigestKey{fixture.TargetLookupKey})
	if err != nil {
		t.Fatal(err)
	}
	key, err = identity.NewIdempotencyKey([]byte("m38-native-transfer-ack-consume"))
	if err != nil {
		t.Fatal(err)
	}
	req := TransferConsumeRequest{Origin: generator.config.Target.Origin(), TenantID: fixture.SourceRequest.TenantID, FlowID: fixture.TargetBinding.ID,
		Cookie: fixture.Target.Token, Proof: generated.Proof, RequestKey: key, Network: network}
	unknown, err := consumer.Consume(ctx, req)
	var ambiguous identity.UnknownCommitError
	if !fault.hit.Load() || !errors.As(err, &ambiguous) || unknown.Receipt.Outcome != identity.CommitOutcomeUnknown ||
		unknown.Receipt.Binding.CommandID != ambiguous.CommandID || unknown.Recovery == (TransferConsumeRecovery{}) ||
		unknown.Token != (session.Token{}) || unknown.Child != (session.Session{}) {
		t.Fatal("lost acknowledgement disclosed a child or falsely resolved its outcome", err)
	}
	// An independent primary read verifies the acknowledgement was lost after
	// the actual commit, not after a rollback or the earlier reservation.
	var state string
	var issued, used int
	if err := pool.Raw().QueryRow(ctx, `SELECT j.state,
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.session.transfer-consume'),
 (SELECT uses FROM public.capability_identity_one_use WHERE origin_command_id=$3)
 FROM identity.commands j WHERE tenant_id=$1 AND command_id=$2`, string(req.TenantID), mustCommandBytes(t, ambiguous.CommandID), string(generated.Receipt.Binding.CommandID)).Scan(&state, &issued, &used); err != nil || state != "committed" || issued != 1 || used != 1 {
		t.Fatal("late acknowledgement fault did not retain the single committed effect", state, issued, used, err)
	}
	// Advance only the consumer clock, not the database or original evidence.
	// Normal credential admission now rejects even the original browser flow.
	later := generator.config
	later.Execution.Clock = sessionReadClock(func() time.Time { return fixture.TargetBinding.ExpiresAt.Add(time.Second) })
	restartedGenerator, err := NewTransferGenerator(pool, later)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewTransferConsumer(restartedGenerator, []session.DigestKey{fixture.TargetLookupKey})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := restarted.Consume(ctx, req); err == nil || out != (TransferConsumeResult{}) {
		t.Fatal("expired target cookie was accepted by normal admission", err)
	}
	p := &transferConsumePhase{binding: unknown.Receipt.Binding}
	caller := p.caller()
	wrong := caller
	wrong.Request.Subject.ID = "other-user"
	if out, err := restarted.Recover(ctx, unknown.Recovery, wrong); err == nil || out.Binding.CommandID != "" {
		t.Fatal("recovery handle substituted for current caller authority", err)
	}
	recovered, err := restarted.Recover(ctx, unknown.Recovery, caller)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Binding != unknown.Receipt.Binding || recovered.Feature == nil ||
		recovered.Feature.Operation.OperationID != session.SessionTransferConsumeAction {
		t.Fatal("late recovery did not return this original receipt", recovered.Outcome, err)
	}
}

func (c *transferCommitAckConn) Write(p []byte) (int, error) {
	if c.fault.statement != "" && bytes.Contains(p, []byte(c.fault.statement)) {
		c.mutation.Store(true)
	}
	return c.Conn.Write(p)
}

func (c *transferCommitAckConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if len(c.pending)+n > (16<<20)+5 {
		return 0, io.ErrUnexpectedEOF
	}
	c.pending = append(c.pending, p[:n]...)
	for len(c.pending) >= 5 {
		size := binary.BigEndian.Uint32(c.pending[1:5])
		if size < 4 || size > 16<<20 {
			return 0, io.ErrUnexpectedEOF
		}
		if len(c.pending) < int(size)+1 {
			break
		}
		message := c.pending[:int(size)+1]
		if message[0] == 'C' && bytes.Equal(message[5:], []byte("COMMIT\x00")) && c.mutation.Load() && c.fault.hit.CompareAndSwap(false, true) {
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		if message[0] == 'Z' && len(message) == 6 && message[5] == 'I' {
			c.mutation.Store(false)
		}
		c.pending = c.pending[len(message):]
	}
	return n, err
}

func TestTransferAckFaultReaderPreservesPartialFrame(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(time.Second)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = server.Write([]byte{'Z', 0, 0})
		_ = server.Close()
	}()
	defer func() { <-done }()
	conn := &transferCommitAckConn{Conn: client, fault: &transferCommitAckFault{}}
	var output [8]byte
	n, _ := conn.Read(output[:])
	if n != 3 || !bytes.Equal(output[:n], []byte{'Z', 0, 0}) {
		t.Fatal("transfer acknowledgement fault reader discarded partial frame bytes")
	}
}
