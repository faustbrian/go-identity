//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This synthetic fixture preserves the native reveal attribution and journal
// shape. It cannot reveal a URI or activate, confirm, send or erase a factor.
func totpURIOutputMigrationDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, []byte) {
	t.Helper()
	ctx, pool, scope, enrollment, plan := totpEnrollmentOutputDatabase(t)
	spec, _ := enrollment.Feature()
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.totp-uri", SchemaID: "mfa-totp-uri", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.CorrelationID = string(spec.Binding.CommandID)
	spec.Fields = []identity.FeatureField{{Name: "factor.before", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}}}
	command := featureCodecCommand(t, spec)
	plan.Feature = &FeatureRegistration{Contributor: plan.Feature.Contributor, Operation: spec.Operation}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.uri-revealed.v1", BeforeVersion: 1, AfterVersion: 2}
	plan.Audits[0].EventType = spec.Operation.OperationID
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, q.canonical)
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(q, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "uri-output-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 1, AfterVersion: 2}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	// Column and partial index definitions mirror URIRevealMigrationSource;
	// this package intentionally does not import its descendant MFA module.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.totp_factors
 ADD COLUMN row_version identity.version NOT NULL DEFAULT 2,
 ADD COLUMN reveal_consumed boolean NOT NULL DEFAULT false,
 ADD COLUMN reveal_command_id bytea CHECK(octet_length(reveal_command_id)=16),
 ADD COLUMN reveal_before_version identity.version,
 ADD COLUMN reveal_purpose text COLLATE "C" NOT NULL DEFAULT 'identity.mfa.totp-uri' CHECK(reveal_purpose='identity.mfa.totp-uri'),
 ADD CONSTRAINT mfa_reveal_attribution CHECK ((reveal_command_id IS NULL AND reveal_before_version IS NULL) OR (reveal_consumed AND reveal_command_id IS NOT NULL AND reveal_before_version IS NOT NULL)),
 ADD CONSTRAINT mfa_reveal_command FOREIGN KEY(tenant_id,reveal_purpose,reveal_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id);
CREATE UNIQUE INDEX mfa_reveal_command_unique ON identity_mfa.totp_factors(tenant_id,reveal_command_id) WHERE reveal_command_id IS NOT NULL;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.totp-uri',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.totp-uri','committed',3,3,$1,now(),now(),now(),now(),1,'committed',$5,now(),$6,4,2,2,decode(repeat('5c',64),'hex'),$6);
UPDATE identity_mfa.totp_factors SET reveal_consumed=true,reveal_command_id=$1,reveal_before_version=1
 WHERE tenant_id=$2 AND user_id=$7;`, pgx.QueryExecModeSimpleProtocol,
		key, string(scope.TenantID), fingerprint[:], q.safeFields, result, encoded, string(scope.UserID)); err != nil {
		t.Fatal("populate original native URI reveal custody", err)
	}
	return ctx, pool, scope, key
}

func installTOTPURIOutputMigration(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (UserAnonymizeTOTPURIOutputMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install URI output migration", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUserAnonymizeTOTPURIOutputMigrationPreservesPopulatedRelations(t *testing.T) {
	ctx, pool, _, _ := totpURIOutputMigrationDatabase(t)
	read := func() string {
		t.Helper()
		var snapshot string
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT jsonb_object_agg(c.relname,pg_relation_filenode(c.oid))::text FROM pg_class c
 WHERE c.oid='identity.commands'::regclass OR c.oid IN (
 SELECT indexrelid FROM pg_index WHERE indrelid='identity.commands'::regclass)),
 (SELECT count(*) FROM identity.commands)`).Scan(&snapshot, &count); err != nil || count < 3 {
			t.Fatal("missing populated original journal", count, err)
		}
		return snapshot
	}
	before := read()
	history, err := (UserAnonymizeTOTPURIOutputMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if after := read(); after != before {
			t.Fatal("URI disposition rewrote populated command heap or indexes", i)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint
 WHERE conrelid='identity.commands'::regclass AND conname='identity_totp_uri_output_disposition_shape'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("URI expansion and validation were not separate", err)
		}
	}
}

const testEraseTOTPURIOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_uri_output_erased_cascade_id=$2,totp_uri_output_erased_generation=1 WHERE command_id=$1`

func TestUserAnonymizeTOTPURIOutputMigrationDefensiveCustody(t *testing.T) {
	ctx, pool, scope, key := totpURIOutputMigrationDatabase(t)
	installTOTPURIOutputMigration(t, ctx, pool)
	read := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (string, bool) {
		t.Helper()
		var snapshot string
		var output bool
		if err := reader.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['totp_uri_output_erased_cascade_id','totp_uri_output_erased_generation']
 -CASE WHEN command_id=$1 THEN ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f))::text,
 (SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1)`, key).Scan(&snapshot, &output); err != nil {
			t.Fatal("read retained URI and unrelated custody", err)
		}
		return snapshot, output
	}
	before, output := read(pool.Raw())
	if !output {
		t.Fatal("fixture did not retain URI output")
	}
	for _, test := range []struct{ name, mutation string }{
		{"legal hold", `UPDATE identity.users SET legal_hold=true`},
		{"stale subject version", `UPDATE identity.users SET version=3`},
		{"stale privacy epoch", `UPDATE identity.users SET privacy_epoch=3`},
		{"stale current hold version", `UPDATE identity.user_anonymize_cascades SET legal_hold_version=2`},
		{"missing MFA admission", `DELETE FROM identity.user_anonymize_consumers WHERE consumer_id='identity/mfa'`},
		{"missing native reveal", `UPDATE identity_mfa.totp_factors SET reveal_consumed=false,reveal_command_id=NULL,reveal_before_version=NULL`},
		{"unapplied native reveal", `UPDATE identity_mfa.totp_factors SET row_version=1`},
		{"exhausted native reveal version", `UPDATE identity_mfa.totp_factors SET reveal_before_version=18446744073709551615,row_version=18446744073709551615`},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			if _, err := tx.Exec(ctx, test.mutation); err != nil {
				t.Fatal("prepare denied synthetic custody", err)
			}
			_, err = tx.Exec(ctx, testEraseTOTPURIOutputSQL, key, string(scope.CascadeID))
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Fatal("URI disposition accepted missing native lineage or admission", err)
			}
		})
	}
	for _, mutation := range []string{
		"result=decode('a0','hex')",
		"preparation_started_generation=1",
		"preparation_profile=3",
	} {
		t.Run("nonexact initial transition "+mutation, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			_, err = tx.Exec(ctx, `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_uri_output_erased_cascade_id=$2,totp_uri_output_erased_generation=1, `+mutation+` WHERE command_id=$1`, key, string(scope.CascadeID))
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Fatal("URI disposition accepted an unrelated transition", mutation, err)
			}
		})
	}
	for _, test := range []struct {
		name, statement string
		cascade         bool
	}{
		{"unmarked erasure", `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL WHERE command_id=$1`, false},
		{"partial cascade marker", `UPDATE identity.commands SET totp_uri_output_erased_cascade_id=$2 WHERE command_id=$1`, true},
		{"partial generation marker", `UPDATE identity.commands SET totp_uri_output_erased_generation=1 WHERE command_id=$1`, false},
		{"ciphertext replacement", `UPDATE identity.commands SET preparation_ciphertext=decode('02','hex') WHERE command_id=$1`, false},
		{"unrelated enrollment output", `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_uri_output_erased_cascade_id=$2,totp_uri_output_erased_generation=1 WHERE purpose='identity.mfa.enable' AND command_id<>$1`, true},
	} {
		t.Run("non-disposition preparation transition "+test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			var statementErr error
			if !test.cascade {
				_, statementErr = tx.Exec(ctx, test.statement, key)
			} else {
				_, statementErr = tx.Exec(ctx, test.statement, key, string(scope.CascadeID))
			}
			if pgErr, ok := errors.AsType[*pgconn.PgError](statementErr); !ok || pgErr.Code != "23514" {
				t.Fatal("generic preparation mutation escaped native guards", statementErr)
			}
		})
	}
	t.Run("exact disposition and immutable custody", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if _, err := tx.Exec(ctx, testEraseTOTPURIOutputSQL, key, string(scope.CascadeID)); err != nil {
			t.Fatal("exact native URI output disposition failed", err)
		}
		if after, output := read(tx); after != before || output {
			t.Fatal("URI disposition changed original receipt, plan, input, factor or unrelated output")
		}
		if _, err := tx.Exec(ctx, testEraseTOTPURIOutputSQL, key, string(scope.CascadeID)); err != nil {
			t.Fatal("exact URI marker replay failed", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE totp_uri_marker_shape (LIKE identity.commands INCLUDING CONSTRAINTS) ON COMMIT DROP;
 INSERT INTO pg_temp.totp_uri_marker_shape SELECT * FROM identity.commands WHERE command_id=$1`, pgx.QueryExecModeSimpleProtocol, key); err != nil {
			t.Fatal(err)
		}
		for _, generation := range []string{"1", "18446744073709551615"} {
			if _, err := tx.Exec(ctx, `UPDATE pg_temp.totp_uri_marker_shape SET totp_uri_output_erased_generation=$1::text::numeric`, generation); err != nil {
				t.Fatal("valid exact uint64 marker rejected", generation, err)
			}
		}
		for _, generation := range []string{"0", "-1", "18446744073709551616", "1.5", "1.0", "NaN", "Infinity"} {
			probe, err := tx.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = probe.Exec(ctx, `UPDATE pg_temp.totp_uri_marker_shape SET totp_uri_output_erased_generation=$1::text::numeric`, generation)
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.ConstraintName != "identity_totp_uri_output_disposition_shape" {
				t.Fatal("invalid exact uint64 marker accepted", generation, err)
			}
			if err := probe.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
		for _, mutation := range []string{"totp_uri_output_erased_generation=2", "totp_uri_output_erased_cascade_id=NULL,totp_uri_output_erased_generation=NULL", "preparation_ciphertext=decode('01','hex'),preparation_ciphertext_generation=2", "result=decode('a0','hex')"} {
			probe, err := tx.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = probe.Exec(ctx, `UPDATE identity.commands SET `+mutation+` WHERE command_id=$1`, key)
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Fatal("disposed URI custody changed", mutation, err)
			}
			if err := probe.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if after, output := read(pool.Raw()); after != before || !output {
			t.Fatal("rollback lost original URI custody")
		}
	})
	t.Run("commit retains original terminal custody", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if _, err := tx.Exec(ctx, testEraseTOTPURIOutputSQL, key, string(scope.CascadeID)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if after, output := read(pool.Raw()); after != before || output {
			t.Fatal("commit changed retained receipt, input, plan, attribution or unrelated output")
		}
		var cascade, generation string
		if err := pool.Raw().QueryRow(ctx, `SELECT totp_uri_output_erased_cascade_id,totp_uri_output_erased_generation::text FROM identity.commands WHERE command_id=$1`, key).Scan(&cascade, &generation); err != nil || cascade != string(scope.CascadeID) || generation != "1" {
			t.Fatal("committed output lost exact disposition marker", err)
		}
	})
}

func TestUserAnonymizeTOTPURIOutputMigrationAllowsReleasedHold(t *testing.T) {
	ctx, pool, scope, key := totpURIOutputMigrationDatabase(t)
	installTOTPURIOutputMigration(t, ctx, pool)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if _, err := tx.Exec(ctx, `UPDATE identity.user_anonymize_cascades
 SET legal_hold=true WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)); err != nil {
		t.Fatal("preserve the original held admission", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE identity.users
 SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("record the later lawful hold release", err)
	}
	if _, err := tx.Exec(ctx, testEraseTOTPURIOutputSQL, key, string(scope.CascadeID)); err != nil {
		t.Fatal("the original held scope cannot dispose URI output after a genuine release", err)
	}
	var output bool
	if err := tx.QueryRow(ctx, `SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, key).Scan(&output); err != nil || output {
		t.Fatal("released disposal did not remove the retained URI output", err)
	}
}

func TestUserAnonymizeTOTPURIOutputMigrationPreservesPreparationGuard(t *testing.T) {
	ctx, pool, scope, key := totpURIOutputMigrationDatabase(t)
	history, err := (UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (string, string) {
		t.Helper()
		var function, trigger string
		if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_functiondef('identity.guard_command_preparation()'::regprocedure),pg_get_triggerdef(oid)
 FROM pg_trigger WHERE tgrelid='identity.commands'::regclass AND tgname='identity_command_preparation_immutable'`).Scan(&function, &trigger); err != nil {
			t.Fatal(err)
		}
		return function, trigger
	}
	functionBefore, triggerBefore := read()
	installTOTPURIOutputMigration(t, ctx, pool)
	functionAfter, triggerAfter := read()
	if functionBefore != functionAfter || triggerBefore == triggerAfter {
		t.Fatal("URI output replaced original guard function or failed to extend predicate")
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if _, err := tx.Exec(ctx, `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_enrollment_output_erased_cascade_id=$1,totp_enrollment_output_erased_generation=1 WHERE purpose='identity.mfa.enable'`, string(scope.CascadeID)); err != nil {
		t.Fatal("URI output disabled earlier selected enrollment exception", err)
	}
	if _, err := tx.Exec(ctx, testEraseTOTPURIOutputSQL, key, string(scope.CascadeID)); err != nil {
		t.Fatal("prior exception disabled new URI output disposition", err)
	}
}

func TestUserAnonymizeTOTPURIOutputMigrationRequiresInstalledNativeGuards(t *testing.T) {
	ctx, pool, _, _ := totpURIOutputMigrationDatabase(t)
	history, err := (UserAnonymizeTOTPURIOutputMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, mutation string }{
		{"missing unique reveal lineage", `DROP INDEX identity_mfa.mfa_reveal_command_unique`},
		{"disabled original preparation guard", `ALTER TABLE identity.commands DISABLE TRIGGER identity_command_preparation_immutable`},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			if _, err := tx.Exec(ctx, test.mutation); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, history[0].UpSQL())
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "55000" {
				t.Fatal("migration accepted missing native prerequisites", err)
			}
		})
	}
	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='identity.commands'::regclass AND attname='totp_uri_output_erased_cascade_id' AND NOT attisdropped)`).Scan(&installed); err != nil || installed {
		t.Fatal("failed URI installation left a partial schema", err)
	}
}
