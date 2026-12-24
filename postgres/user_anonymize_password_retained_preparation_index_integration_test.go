//go:build integration

package postgres

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// A tenant with many committed completions and admin password sets, all of
// which keep their output, must answer the unattributed probe from the
// partial indexes alone.
func TestUserAnonymizePasswordRetainedPreparationIndexPlan(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	keys := RequestKeyMigrationSource{Base: preparation, Version: 15}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 16}
	installUnlinkPreparationHistory(t, ctx, pool, input)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('plan',decode(repeat('04',32),'hex'));
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('05'||lpad(to_hex(n),30,'0'),'hex'),'plan-dense',
  CASE WHEN n%2=0 THEN 'identity.password.reset-complete' ELSE 'identity.admin.user-password-set' END,
  decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,6000) n
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,
 command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),decode('b0','hex'),1,1,1,decode(repeat('5e',64),'hex') FROM claims;
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT 'plan',tenant_id,'admin','user','POST',purpose,decode(lpad(encode(command_id,'hex'),64,'0'),'hex'),command_id,decode(repeat('01',32),'hex'),1,decode('a0','hex'),decode(repeat('06',32),'hex'),decode(repeat('5f',64),'hex')
 FROM identity.commands WHERE purpose='identity.admin.user-password-set';
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('06'||lpad(to_hex(n),30,'0'),'hex'),'plan-other','identity.password.change',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,20000) n
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT 'plan',tenant_id,'other','user','POST',purpose,decode(lpad(encode(command_id,'hex'),64,'0'),'hex'),command_id,decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM claims;`, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal("populate a dense committed tenant", err)
	}
	history, err := (UserAnonymizePasswordRetainedPreparationIndexMigrationSource{Version: 30, MappingVersion: 31, InputVersion: 32}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("build", step.Name(), err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.commands; ANALYZE identity.request_key_mappings;`); err != nil {
		t.Fatal(err)
	}
	sql := passwordResidueStorage{}.residueSQL()
	unattributed := sql[strings.LastIndex(sql, ", EXISTS(SELECT 1 FROM identity.commands\n  WHERE tenant_id=$1 AND purpose IN")+2:]
	rows, err := pool.Raw().Query(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) SELECT `+unattributed, "plan-dense")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	rows.Close()
	plan := strings.Join(lines, "\n")
	t.Log(plan)
	if strings.Contains(plan, "Seq Scan") {
		t.Fatal("the unattributed probe scanned a table")
	}
	// The orphan arm must drive from the retained admin input index; the
	// global command_id index may appear only as a never-executed lookup.
	if strings.Count(plan, "using request_key_mappings_admin_password_set_retained_input") < 2 {
		t.Fatal("the orphan arm did not read its tenant's retained admin input index")
	}
	for _, line := range lines {
		if strings.Contains(line, "request_key_mappings_command_id_key") && !strings.Contains(line, "(never executed)") {
			t.Fatal("a probe arm walked the global command_id index", line)
		}
	}
	for _, index := range []string{"commands_uncommitted_retained_preparation", "commands_uncommitted_admin_password_set", "request_key_mappings_admin_password_set_retained_input"} {
		if !strings.Contains(plan, index) {
			t.Fatal("the unattributed probe did not seek its partial index", index)
		}
	}
	var unattributedNow bool
	if err := pool.Raw().QueryRow(ctx, `SELECT `+unattributed, "plan-dense").Scan(&unattributedNow); err != nil || unattributedNow {
		t.Fatal("committed completions and admin sets were reported unattributed", err)
	}
	// A crash between ResolvePreparedRequestKey and ReserveCommand leaves a
	// sealed admin set input with a claim but no command row.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(repeat('0e',16),'hex'),'plan-dense','identity.admin.user-password-set',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('plan','plan-dense','admin','user','POST','identity.admin.user-password-set',decode(repeat('0e',32),'hex'),decode(repeat('0e',16),'hex'),decode(repeat('01',32),'hex'),1,decode('a0','hex'),decode(repeat('06',32),'hex'),decode(repeat('5f',64),'hex'))`, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal("seed an orphan admin set input", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT `+unattributed, "plan-dense").Scan(&unattributedNow); err != nil || !unattributedNow {
		t.Fatal("an admin set input without its command row was not reported unattributed", err)
	}
}
