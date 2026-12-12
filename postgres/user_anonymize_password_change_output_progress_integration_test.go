//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePasswordChangeOutputProgressAtomicPredecessor(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	scope, selection := passwordChangeOutputProgressFixture(t, ctx, pool, 1)
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	lock := func(t *testing.T, tx pgx.Tx) UserAnonymizePasswordChangeOutputProgressWork {
		t.Helper()
		work, err := LockUserAnonymizePasswordChangeOutputProgress(ctx, tx, scope, selection)
		if err != nil {
			t.Fatal("lock current enrolled password progress", err)
		}
		return work
	}
	read := func(t *testing.T, work UserAnonymizePasswordChangeOutputProgressWork) UserAnonymizePasswordChangeOutputProgress {
		t.Helper()
		got, err := work.Current()
		if err != nil {
			t.Fatal("read transaction-bound progress", err)
		}
		return got
	}
	first := passwordChangeOutputProgressCommand(t, 0x68)
	last := passwordChangeOutputProgressCommand(t, 0xd0)
	if string(last) >= string(first) {
		t.Fatal("fixture must distinguish binary command ordering from encoded ordering")
	}
	t.Run("empty initial page requires explicit exhaustion", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		got, err := work.Advance(ctx, "", "", true)
		if err != nil || got.After != "" || !got.Exhausted || got.UpdatedAt.IsZero() {
			t.Fatal("an empty final origin inventory did not retain explicit exhaustion", err)
		}
	})
	t.Run("concurrent worker cannot pass the original admission lock", func(t *testing.T) {
		owner := begin(t)
		work := lock(t, owner)
		contender := begin(t)
		waiting, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		if _, err := LockUserAnonymizePasswordChangeOutputProgress(waiting, contender, scope, selection); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("a concurrent worker escaped serialized admitted progress", err)
		}
		if err := contender.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) && !contender.Conn().IsClosed() {
			t.Fatal(err)
		}
		if _, err := work.Advance(ctx, "", first, false); err != nil {
			t.Fatal("cancelled contender changed the admitted predecessor", err)
		}
	})
	t.Run("work context cannot be renewed", func(t *testing.T) {
		tx := begin(t)
		original, cancel := context.WithTimeout(ctx, time.Second)
		work, err := LockUserAnonymizePasswordChangeOutputProgress(original, tx, scope, selection)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := work.Current(); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled Work disclosed a reusable predecessor", err)
		}
		if _, err := work.Advance(ctx, "", first, false); !errors.Is(err, context.Canceled) {
			t.Fatal("a replacement context renewed expired Work", err)
		}
		var empty bool
		if err := tx.QueryRow(ctx, `SELECT password_change_output_after=''::bytea AND NOT password_change_output_exhausted
 AND password_change_output_updated_at IS NULL FROM identity.user_anonymize_consumers
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID)).Scan(&empty); err != nil || !empty {
			t.Fatal("cancelled Work retained progress", err)
		}
	})

	t.Run("rollback retains initial predecessor", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		if read(t, work) != (UserAnonymizePasswordChangeOutputProgress{}) {
			t.Fatal("new enrolled row did not begin at the initial predecessor")
		}
		got, err := work.Advance(ctx, "", first, false)
		if err != nil || got.After != first || got.Exhausted || got.Held || got.UpdatedAt.IsZero() || got.UpdatedAt.Location() != time.UTC {
			t.Fatal("first provisional page did not advance exact progress", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		next := begin(t)
		if read(t, lock(t, next)) != (UserAnonymizePasswordChangeOutputProgress{}) {
			t.Fatal("rollback retained provisional page progress")
		}
	})

	t.Run("committed binary predecessor survives reconstruction", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		for _, candidate := range []struct {
			expected, next identity.CommandID
			exhausted      bool
		}{
			{first, last, false}, {"", "", false}, {"", "malformed", false},
		} {
			if _, err := work.Advance(ctx, candidate.expected, candidate.next, candidate.exhausted); err == nil {
				t.Fatal("invalid or stale predecessor advanced enrolled progress")
			}
		}
		got, err := work.Advance(ctx, "", first, false)
		if err != nil || got.After != first {
			t.Fatal("rejected attempts poisoned a valid exact predecessor", err)
		}
		if _, err := work.Advance(ctx, first, last, false); err == nil {
			t.Fatal("one scoped Work advanced a second page")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		retry := begin(t)
		current := lock(t, retry)
		if got := read(t, current); got.After != first || got.Exhausted || got.UpdatedAt.IsZero() {
			t.Fatal("a new transaction lost the committed predecessor")
		}
		if _, err := current.Advance(ctx, "", last, false); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("an uncertain-commit retry skipped the committed predecessor", err)
		}
		if _, err := current.Advance(ctx, first, "", true); err == nil {
			t.Fatal("final exhaustion moved the binary predecessor backwards")
		}
		if _, err := current.Advance(ctx, first, last, false); err != nil {
			t.Fatal("decoded binary successor was rejected by encoded ordering", err)
		}
		if err := retry.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("compare and swap checks the persisted predecessor", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		key, err := passwordChangeOutputProgressCursor(passwordChangeOutputProgressCommand(t, 0xf0))
		if err != nil {
			t.Fatal(err)
		}
		// A second enlisted owner cannot turn a previously locked observation
		// into permission to overwrite a newer staged predecessor.
		if _, err := tx.Exec(ctx, `UPDATE identity.user_anonymize_consumers
 SET password_change_output_after=$3,password_change_output_updated_at=clock_timestamp()
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID), key); err != nil {
			t.Fatal(err)
		}
		if _, err := work.Advance(ctx, last, last, true); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("an unchanged persisted predecessor was not required by the CAS", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("exhaustion is explicit and cannot reopen", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		if _, err := work.Advance(ctx, last, last, false); err == nil {
			t.Fatal("unchanged nonfinal predecessor was accepted")
		}
		got, err := work.Advance(ctx, last, last, true)
		if err != nil || got.After != last || !got.Exhausted {
			t.Fatal("explicit zero-row final page was not persisted", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		retry := begin(t)
		current := lock(t, retry)
		if got := read(t, current); !got.Exhausted || got.After != last {
			t.Fatal("new work did not recover explicit exhaustion")
		}
		if _, err := current.Advance(ctx, last, last, true); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("exhausted row admitted another advancement", err)
		}
	})

	t.Run("frozen contract and exact admission reject without mutation", func(t *testing.T) {
		for _, change := range []func(*UserAnonymizeCascadeScope, *UserAnonymizePasswordChangeOutputSelection){
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePasswordChangeOutputSelection) { s.Generation++ },
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePasswordChangeOutputSelection) {
				s.UserID = "other-user"
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePasswordChangeOutputSelection) {
				s.Contract.Version++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePasswordChangeOutputSelection) {
				s.Contract.Fingerprint[0]++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePasswordChangeOutputSelection) {
				s.RetentionPolicyVersion++
			},
		} {
			tx := begin(t)
			candidate, selected := scope, selection
			change(&candidate, &selected)
			if _, err := LockUserAnonymizePasswordChangeOutputProgress(ctx, tx, candidate, selected); err == nil {
				t.Fatal("stale or foreign admission obtained progress Work")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
		tx := begin(t)
		if got := read(t, lock(t, tx)); got.After != last || !got.Exhausted {
			t.Fatal("rejected admission changed durable progress")
		}
	})

	t.Run("database guard rejects regressions and reopening", func(t *testing.T) {
		for _, mutation := range []string{
			`password_change_output_after=''::bytea,password_change_output_exhausted=false,password_change_output_updated_at=NULL`,
			`password_change_output_exhausted=false,password_change_output_updated_at=clock_timestamp()`,
			`password_change_output_updated_at='infinity'::timestamptz`,
		} {
			tx := begin(t)
			_, err := tx.Exec(ctx, `UPDATE identity.user_anonymize_consumers SET `+mutation+`
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID))
			pgErr, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || pgErr.Code != "23514" {
				t.Fatal("database accepted a regressed or reopened progress tuple", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("hold hides progress and permits no advance", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal(err)
		}
		tx := begin(t)
		work := lock(t, tx)
		if got := read(t, work); got != (UserAnonymizePasswordChangeOutputProgress{Held: true}) {
			t.Fatal("held admission disclosed output-family progress")
		}
		if _, err := work.Advance(ctx, last, last, true); err == nil {
			t.Fatal("held Work accepted progress mutation")
		}
	})
}

func passwordChangeOutputProgressCommand(t *testing.T, first byte) identity.CommandID {
	t.Helper()
	key := make([]byte, 16)
	key[0] = first
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func passwordChangeOutputProgressFixture(t *testing.T, ctx context.Context, pool *database.Pool, count int32) (UserAnonymizeCascadeScope, UserAnonymizePasswordChangeOutputSelection) {
	t.Helper()
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	fence := UserAnonymizeFenceMigrationSource{Base: base, Version: 12, ValidationVersion: 13}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 14}
	installUnlinkPreparationHistory(t, ctx, pool, cascades)
	history, err := cascades.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	progress, err := (UserAnonymizePasswordChangeOutputProgressMigrationSource{Version: 15, ValidationVersion: 16}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installUnlinkPreparationHistory(t, ctx, pool, anonymizeAdmissionsHistory(append(history, progress...)))
	contracts := testUserAnonymizeContracts()
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	ownerKey := make([]byte, 16)
	ownerKey[0], ownerKey[15] = 2, 1
	ownerID, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(ownerKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 SELECT CASE WHEN n<=($1*99/100)+1 THEN 'progress-dense' ELSE 'progress-sparse' END,
 'user-'||n::text,'suspended',2,2,2,'anonymization-pending' FROM generate_series(1,$1) n;
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('02'||lpad(to_hex(n),30,'0'),'hex'),
 CASE WHEN n<=($1*99/100)+1 THEN 'progress-dense' ELSE 'progress-sparse' END,
 'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,$1) n
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now() FROM claims;
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
 SELECT CASE WHEN n<=($1*99/100)+1 THEN 'progress-dense' ELSE 'progress-sparse' END,lpad(n::text,21,'0')||'A',1,
 'user-'||n::text,decode('02'||lpad(to_hex(n),30,'0'),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,
 CASE WHEN n=1 THEN $2 ELSE 'progress-event-'||n::text END,
 'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending' FROM generate_series(1,$1) n;
INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN jsonb_array_elements($3::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`,
		pgx.QueryExecModeSimpleProtocol, count, lifecycleEventID(ownerID, 0), manifest); err != nil {
		t.Fatal("seed exact enrolled consumers and original committed admission", err)
	}
	return UserAnonymizeCascadeScope{TenantID: "progress-dense", UserID: "user-1", CascadeID: "000000000000000000001A", Generation: 1},
		UserAnonymizePasswordChangeOutputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
}
