//go:build integration

package postgres

import (
	"bytes"
	"strconv"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Kernel storage fixture: real PostgreSQL guards and original canonical native
// declaration/receipt, with opaque input/output. The separate Reference fixture
// owns actual Password cryptography, protected execution and audit persistence.
func TestPasswordChangeAbortedCustodyNativeTransaction(t *testing.T) {
	f := passwordChangeAbortedCustodyNativeDatabase(t, true)
	before := f.snapshot(t, f.pool.Raw())
	tx := f.begin(t)
	if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, tx, f.scope, f.selection, f.original, f.owner); got != 0 || err == nil {
		t.Fatal("expansion-only guards admitted ciphertext inspection", got, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.owner.calls != 0 || f.snapshot(t, f.pool.Raw()) != before {
		t.Fatal("expansion-only custody changed the original")
	}
	installUnlinkPreparationHistory(t, f.ctx, f.pool, passwordChangeAbortedCustodyNativeHistory(t, false))
	passwordChangeAbortedCustodyAssertReady(t, f)

	t.Run("current-hold", func(t *testing.T) {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
			t.Fatal(err)
		}
		held := f.snapshot(t, f.pool.Raw())
		tx := f.begin(t)
		if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, tx, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureHeld {
			t.Fatal("current hold did not preserve original ciphertexts", got, err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if f.owner.calls != 0 || f.snapshot(t, f.pool.Raw()) != held {
			t.Fatal("held erasure inspected input or changed original custody")
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
			t.Fatal(err)
		}
	})
	baseline := f.snapshot(t, f.pool.Raw())
	preserved := passwordChangeAbortedCustodyPreserved(t, f, f.pool.Raw())
	t.Run("authenticated-other", func(t *testing.T) {
		f.owner.matched = false
		defer func() { f.owner.matched = true }()
		tx := f.begin(t)
		if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, tx, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureOther {
			t.Fatal("authenticated other subject gained erasure", got, err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if f.snapshot(t, f.pool.Raw()) != baseline {
			t.Fatal("other-subject result changed original custody")
		}
	})
	t.Run("output-only-must-not-commit", func(t *testing.T) {
		tx := f.begin(t)
		if _, err := LockUserAnonymizeConsumerAdmission(f.ctx, tx, f.scope, f.selection); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, erasePasswordChangeAbortedCustodyOutputSQL, f.key, string(f.scope.TenantID), string(f.scope.CascadeID), "1"); err != nil {
			t.Fatal("stage guarded output half", err)
		}
		if err := tx.Commit(f.ctx); err == nil {
			t.Fatal("output disposition committed without paired input erasure")
		}
		if f.snapshot(t, f.pool.Raw()) != baseline {
			t.Fatal("deferred closure did not restore both ciphertexts")
		}
	})
	rolledBack := f.begin(t)
	if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, rolledBack, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureStaged {
		t.Fatal("stage original paired erasure", got, err)
	}
	passwordChangeAbortedCustodyAssertStaged(t, f, rolledBack)
	if passwordChangeAbortedCustodyPreserved(t, f, rolledBack) != preserved {
		t.Fatal("erasure changed original claim, terminal or declaration")
	}
	if err := rolledBack.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.snapshot(t, f.pool.Raw()) != baseline {
		t.Fatal("outer rollback did not restore exact original ciphertexts")
	}
	committed := f.begin(t)
	if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, committed, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureStaged {
		t.Fatal("stage original paired erasure for commit", got, err)
	}
	if err := committed.Commit(f.ctx); err != nil {
		t.Fatal("commit paired original erasure", err)
	}
	passwordChangeAbortedCustodyAssertStaged(t, f, f.pool.Raw())
	if passwordChangeAbortedCustodyPreserved(t, f, f.pool.Raw()) != preserved {
		t.Fatal("committed erasure changed terminal/declaration/claim or unrelated custody")
	}
	disposed := f.snapshot(t, f.pool.Raw())
	f.owner.calls = 0
	retry := f.begin(t)
	if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, retry, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureStaged {
		t.Fatal("exact retry lost original paired disposition", got, err)
	}
	if err := retry.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.owner.calls != 0 || f.snapshot(t, f.pool.Raw()) != disposed {
		t.Fatal("exact retry reopened input or rewrote original custody")
	}
	refused := f.begin(t)
	if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, refused, f.scope, f.selection, f.committed, f.owner); got != 0 || err == nil {
		t.Fatal("aborted erasure adopted committed comparison", got, err)
	}
	if err := refused.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func passwordChangeAbortedCustodyNativeHistory(t *testing.T, expansionOnly bool) historicalPhoneRetirementHistorySource {
	t.Helper()
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	registration := PasswordRegistrationMigrationSource{Base: CredentialMigrationSource{Base: privacy, Version: 12}, Version: 13}
	preparation := AdmissionPreparationMigrationSource{Base: PreparationMigrationSource{Base: registration, Version: 14}, Version: 15}
	cascades := UserAnonymizeCascadeMigrationSource{Base: UserAnonymizeFenceMigrationSource{Base: preparation, Version: 16, ValidationVersion: 17}, Version: 18}
	keys := RequestKeyPreparationMigrationSource{Base: RequestKeyMigrationSource{Base: cascades, Version: 19}, Version: 20}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: keys, Version: 21, ValidationVersion: 22}
	retirement := UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource{Base: UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 23}, Version: 24, ValidationVersion: 25}
	counters := CounterPreparationMigrationSource{Base: retirement, Version: 26}
	history, err := counters.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []migrations.Source{UserAnonymizeSignupOutputMigrationSource{Version: 27, ValidationVersion: 28}, UserAnonymizePasswordChangeOutputMigrationSource{Version: 29, ValidationVersion: 30}} {
		steps, err := source.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, steps...)
	}
	final, err := (UserAnonymizePasswordChangeAbortedCustodyMigrationSource{Base: historicalPhoneRetirementHistorySource(history), Version: 31, ValidationVersion: 32}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if expansionOnly {
		final = final[:len(final)-1]
	}
	return final
}

func passwordChangeAbortedCustodyNativeDatabase(t *testing.T, expansionOnly bool) unclaimedPasswordChangeRetirementNativeFixture {
	t.Helper()
	f := unclaimedPasswordChangeRetirementNativeDatabase(t)
	installUnlinkPreparationHistory(t, f.ctx, f.pool, passwordChangeAbortedCustodyNativeHistory(t, expansionOnly))
	if !expansionOnly {
		passwordChangeAbortedCustodyAssertReady(t, f)
	}
	o := passwordChangeAbortedCustodyObservationFor(t, f.scope, f.original)
	// One statement timestamp for every time column: the lease shape orders
	// created_at<=heartbeat_at<=updated_at and the terminal shape requires
	// terminal_at=updated_at, which separate clock_timestamp() calls break.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.password.change',$3,$4,$5);
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.password.change','aborted',1,1,$1,now(),now(),now(),now(),
 1,'dependency-failure',$6,now(),4,1,1,$7,$8)`, pgx.QueryExecModeSimpleProtocol, f.key, string(f.scope.TenantID), o.fingerprint, o.fingerprintKeyVersion, o.scope, o.result, []byte("opaque original generated password output"), o.declaration); err != nil {
		t.Fatal("install original canonical negative kernel custody", err)
	}
	return f
}

func passwordChangeAbortedCustodyAssertReady(t *testing.T, f unclaimedPasswordChangeRetirementNativeFixture) {
	t.Helper()
	var predecessorReady, ready bool
	if err := f.pool.Raw().QueryRow(f.ctx, passwordChangeRetirementStorageSQL, passwordChangeRetirementReadinessBodies()...).Scan(&predecessorReady); err != nil {
		t.Fatal("read exact predecessor readiness", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, passwordChangeAbortedCustodyStorageSQL, passwordChangeAbortedCustodyReadinessBodies()...).Scan(&ready); err != nil {
		t.Fatal("read exact aborted custody readiness", err)
	}
	if !predecessorReady || !ready {
		var definitions string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(pg_catalog.pg_get_triggerdef(t.oid),E'\n' ORDER BY t.tgname)
 FROM pg_catalog.pg_trigger t WHERE t.tgrelid='identity.commands'::regclass AND t.tgname IN
 ('identity_password_change_output_disposition_insert','identity_password_change_output_disposition_update','password_change_aborted_custody_requires_erasure')`).Scan(&definitions); err != nil {
			t.Fatal("read sanitized trigger definitions", err)
		}
		t.Fatalf("exact installed readiness mismatch: predecessor=%v aborted=%v; trigger definitions=%s", predecessorReady, ready, definitions)
	}
}

func passwordChangeAbortedCustodyAssertStaged(t *testing.T, f unclaimedPasswordChangeRetirementNativeFixture, q unclaimedPasswordChangeRetirementQuerier) {
	t.Helper()
	var output, input bool
	var marker []byte
	var cascade, generation string
	if err := q.QueryRow(f.ctx, `SELECT c.preparation_ciphertext IS NOT NULL,r.request_preparation_ciphertext IS NOT NULL,
 c.password_change_output_erased_cascade_id,c.password_change_output_erased_generation::text,r.request_preparation_erased_by
 FROM identity.commands c JOIN identity.request_key_mappings r USING(command_id) WHERE c.command_id=$1`, f.key).Scan(&output, &input, &cascade, &generation, &marker); err != nil || output || input || cascade != string(f.scope.CascadeID) || generation != strconv.FormatUint(f.scope.Generation, 10) || !bytes.Equal(marker, f.marker) {
		t.Fatal("paired original ciphertext disposition missing", err)
	}
}

func passwordChangeAbortedCustodyPreserved(t *testing.T, f unclaimedPasswordChangeRetirementNativeFixture, q unclaimedPasswordChangeRetirementQuerier) string {
	t.Helper()
	var snapshot string
	if err := q.QueryRow(f.ctx, `SELECT jsonb_build_object(
 'claims',(SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 'commands',(SELECT jsonb_agg(CASE WHEN command_id=$1 THEN to_jsonb(c)-'preparation_ciphertext'-'preparation_ciphertext_generation'-'password_change_output_erased_cascade_id'-'password_change_output_erased_generation' ELSE to_jsonb(c) END ORDER BY command_id) FROM identity.commands c),
 'mappings',(SELECT jsonb_agg(CASE WHEN command_id=$1 THEN to_jsonb(m)-'request_preparation_ciphertext'-'request_preparation_erased_by' ELSE to_jsonb(m) END ORDER BY command_id) FROM identity.request_key_mappings m),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity_password.replacements r),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades a),
 'consumers',(SELECT jsonb_agg(to_jsonb(n) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers n))::text`, f.key).Scan(&snapshot); err != nil {
		t.Fatal("snapshot original immutable and unrelated custody", err)
	}
	return snapshot
}
