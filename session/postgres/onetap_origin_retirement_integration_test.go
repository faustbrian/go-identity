//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The retirement CAS is the only writer that turns an original issued or
// reserved One Tap pre-auth terminal for retirement. Concurrent or replayed
// retirements must observe the committed terminal row and change nothing.
func TestOneTapPreAuthRetirementCASRetiresOriginalExactlyOnce(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	for _, source := range []migrations.Source{PreAuthMigrationSource{Schema: "session_store", Version: 25}, PreAuthIssueMigrationSource{Schema: "session_store", Version: 26}, OneTapStartPreAuthMigrationSource{Schema: "session_store", Version: 27, ValidationVersion: 28}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	body := bytes.Repeat([]byte{1}, 256)
	digest, evidence, fingerprint := sha256.Sum256(body), [32]byte{37}, [32]byte{41}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE onetap_retirement_seed AS SELECT n,'onetap-tenant'::text tenant,
 decode(lpad(to_hex(n),32,'0'),'hex') command,lpad(n::text,21,'0')||'A' flow FROM generate_series(1,4) n;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,'identity.oauth.onetap-start',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM onetap_retirement_seed;
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command,tenant,'identity.oauth.onetap-start' FROM onetap_retirement_seed;`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.preauth_transactions(tenant_id,flow_id,record,issued_at,expires_at,digest_version,digest,issued_version,version,state,command_id,fingerprint,generation)
 SELECT tenant,flow,$1,'2026-01-01T00:00:00.000000000Z','2026-01-01T00:05:00.000000000Z',1,sha256(convert_to(flow,'UTF8')),1,
 CASE WHEN n=2 THEN 2 ELSE 1 END,CASE WHEN n=2 THEN 'reserved' ELSE 'issued' END,
 CASE WHEN n=2 THEN command END,CASE WHEN n=2 THEN $2::bytea END,CASE WHEN n=2 THEN 1 END
 FROM onetap_retirement_seed`, body, evidence[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.preauth_issuances(tenant_id,command_id,purpose,flow_id,record_digest,binding_digest)
 SELECT tenant,command,'identity.oauth.onetap-start',flow,$1,$2 FROM onetap_retirement_seed`, digest[:], evidence[:]); err != nil {
		t.Fatal(err)
	}
	statement := oneTapPreAuthRetirementSQL(`"session_store"`)
	id := func(n byte) []byte { b := make([]byte, 16); b[15] = n; return b }
	flow := func(n int) string { return string(bytes.Repeat([]byte{'0'}, 20)) + string(rune('0'+n)) + "A" }
	args := func(n int, retirement byte) []any {
		return []any{"onetap-tenant", flow(n), body, "1", id(byte(n)), digest[:], evidence[:], id(retirement), fingerprint[:], "7"}
	}
	type terminal struct {
		state, version, generation string
		command                    []byte
		record                     []byte
	}
	read := func(t *testing.T, n int) terminal {
		t.Helper()
		var row terminal
		if err := pool.Raw().QueryRow(ctx, `SELECT state,version::text,coalesce(generation::text,''),command_id,record FROM session_store.preauth_transactions WHERE tenant_id='onetap-tenant' AND flow_id=$1`, flow(n)).
			Scan(&row.state, &row.version, &row.generation, &row.command, &row.record); err != nil {
			t.Fatal(err)
		}
		return row
	}
	retired := func(t *testing.T, n int, retirement byte) {
		t.Helper()
		row := read(t, n)
		if row.state != "consumed" || row.version != "3" || row.generation != "7" || !bytes.Equal(row.command, id(retirement)) || !bytes.Equal(row.record, body) {
			t.Fatalf("retirement did not leave the exact terminal original: %+v", row)
		}
	}

	t.Run("happy issued and reserved", func(t *testing.T) {
		for _, n := range []int{1, 2} {
			tag, err := pool.Raw().Exec(ctx, statement, args(n, 0x40)...)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("original retirement denied", n, tag.RowsAffected(), err)
			}
			retired(t, n, 0x40)
		}
	})

	t.Run("replay after retirement denied", func(t *testing.T) {
		for _, retirement := range []byte{0x40, 0x41} {
			tag, err := pool.Raw().Exec(ctx, statement, args(1, retirement)...)
			if err != nil || tag.RowsAffected() != 0 || preAuthWriteResult(ctx, tag.RowsAffected(), nil) == nil {
				t.Fatal("replayed retirement changed a terminal original", tag.RowsAffected(), err)
			}
		}
		retired(t, 1, 0x40)
	})

	t.Run("serialized double submit retires once", func(t *testing.T) {
		first, err := pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer first.Release()
		second, err := pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer second.Release()
		winner, err := first.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer winner.Rollback(ctx)
		if tag, err := winner.Exec(ctx, statement, args(3, 0x50)...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("first retirement denied", err)
		}
		loser := make(chan int64, 1)
		go func() {
			tag, err := second.Exec(ctx, statement, args(3, 0x51)...)
			if err != nil {
				loser <- -1
				return
			}
			loser <- tag.RowsAffected()
		}()
		awaitRetirementLockWait(t, ctx, pool.Raw(), second.Conn().PgConn().PID(), loser)
		if err := winner.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if affected := <-loser; affected != 0 {
			t.Fatal("blocked concurrent retirement did not observe the committed terminal row", affected)
		}
		retired(t, 3, 0x50)
	})

	t.Run("racing double submit retires once", func(t *testing.T) {
		var group sync.WaitGroup
		results := make([]int64, 2)
		start := make(chan struct{})
		for i := range results {
			group.Go(func() {
				<-start
				results[i] = raceRetirement(ctx, pool.Raw(), statement, args(4, byte(0x60+i)))
			})
		}
		close(start)
		group.Wait()
		if results[0]+results[1] != 1 || results[0] < 0 || results[1] < 0 {
			t.Fatal("concurrent retirements did not resolve to exactly one", results)
		}
		winner := byte(0x60)
		if results[1] == 1 {
			winner = 0x61
		}
		retired(t, 4, winner)
	})
}

func raceRetirement(ctx context.Context, pool *pgxpool.Pool, statement string, args []any) int64 {
	tag, err := pool.Exec(ctx, statement, args...)
	if err != nil {
		return -1
	}
	return tag.RowsAffected()
}

// awaitRetirementLockWait returns once pid waits on a row lock. It fails
// instead of hanging when the waiter finishes early or the deadline passes.
func awaitRetirementLockWait[T any](t *testing.T, ctx context.Context, pool *pgxpool.Pool, pid uint32, finished chan T) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		var waiting bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case result := <-finished:
			finished <- result
			t.Fatal("concurrent writer finished without waiting on the held row lock", result)
		case <-deadline.C:
			t.Fatal("concurrent writer never waited on the held row lock")
		case <-time.After(5 * time.Millisecond):
		}
	}
}
