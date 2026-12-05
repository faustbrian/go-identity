//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAnonymizedLastLoginMethodCleanerPendingBoundedDrain(t *testing.T) {
	ctx, pool, repository := lastLoginMethodReadDatabase(t)
	base := kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	privacy := kernel.PrivacyExportMigrationSource{Base: base, Version: 40}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 41, ValidationVersion: 42}
	installed, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 43}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(installed):] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install native anonymization suffix", err)
		}
	}
	for _, source := range []migrations.Source{
		LastLoginMethodErasureMigrationSource{Schema: "session_store", Version: 162},
		LastLoginMethodPreferenceMigrationSource{Schema: "session_store", Version: 163},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install optional preference history", err)
			}
		}
	}
	const tenant, subject = "last-method-tenant", "target"
	const cascade = "AgICAgICAgICAgICAgICAg"
	const event = "04bb28b72e0979cb0af85f72f0e1c515c40346d80896f9371902d39005978389"
	const seedRows = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('last-method-tenant','target','active',1),('last-method-tenant','other','active',1),('foreign-tenant','target','active',1);
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 VALUES('last-method-tenant','target','a-consent','notice-v1','2026-01-01T10:00:00.000000123Z'),
 ('last-method-tenant','target','b-observation','notice-v1','2026-01-01T10:00:00.000000123Z'),
 ('last-method-tenant','target','c-cleared','notice-v1','2026-01-01T10:00:00.000000123Z'),
 ('last-method-tenant','other','a-consent','notice-v1','2026-01-01T10:00:00.000000123Z'),
 ('foreign-tenant','target','a-consent','notice-v1','2026-01-01T10:00:00.000000123Z');
 UPDATE session_store.last_login_methods SET cleared_at='2026-01-02T10:00:00.000000123Z'
 WHERE tenant_id='last-method-tenant' AND user_id='target' AND namespace='c-cleared'`
	if _, err := pool.Raw().Exec(ctx, seedRows); err != nil {
		t.Fatal("seed actual consent, clear and independent scope rows", err)
	}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "b-observation", NoticeVersion: "notice-v1", Methods: []session.LoginMethodID{"password"}, Retention: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	observation, err := policy.Observe("password", time.Date(2026, 1, 2, 10, 0, 0, 987654321, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	tag, err := pool.Raw().Exec(ctx, lastLoginMethodRecordSQL(repository.schema), tenant, subject, observation.Namespace, observation.NoticeVersion,
		string(observation.Method), observation.AuthenticatedAt.Format(storedTimeLayout), observation.ExpiresAt.Format(storedTimeLayout))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("record genuine policy observation through native storage", err)
	}
	if got, consent, err := repository.ReadLastLoginMethod(ctx, tenant, subject, "b-observation", "notice-v1"); err != nil || !consent || got != observation {
		t.Fatal("native observation fixture was not readable", err)
	}
	// This is the committed coordinator output, not another admission engine.
	// Admission suspends the subject; the installed terminal trigger cannot run.
	const seedAdmission = `UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,
 privacy_disposition='anonymization-pending',legal_hold=true,legal_hold_version=2
 WHERE tenant_id='last-method-tenant' AND user_id='target';
 WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(repeat('01',16),'hex'),'last-method-tenant','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim`
	if _, err := pool.Raw().Exec(ctx, seedAdmission); err != nil {
		t.Fatal("seed committed pending subject and retained command", err)
	}
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x41}}
	const seedCascade = `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('last-method-tenant',$1,1,'target',decode(repeat('01',16),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('01',32),'hex'),1,2,1,2,1,2,true,2,7,$2,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending')
 RETURNING tenant_id,cascade_id,generation
 ) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'identity/session',1,$3 FROM admitted`
	if _, err := pool.Raw().Exec(ctx, seedCascade, cascade, event, contract.Fingerprint[:]); err != nil {
		t.Fatal("seed exact frozen consumer row", err)
	}
	snapshot := func(query string) string {
		t.Helper()
		var result string
		if err := pool.Raw().QueryRow(ctx, query).Scan(&result); err != nil {
			t.Fatal("snapshot bounded native fixture", err)
		}
		return result
	}
	const allMethods = `SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,user_id,namespace)::text FROM session_store.last_login_methods m`
	const retainedMethods = `SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,user_id,namespace)::text
 FROM session_store.last_login_methods m WHERE tenant_id<>'last-method-tenant' OR user_id<>'target'`
	const retainedState = `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c))::text`
	beforeMethods, beforeForeign, beforeRetained := snapshot(allMethods), snapshot(retainedMethods), snapshot(retainedState)
	worker, err := NewAnonymizedLastLoginMethodCleaner(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, contract, 7)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	for _, wrong := range []kernel.UserAnonymizeCascadeScope{
		{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 2},
		{TenantID: tenant, UserID: "other", CascadeID: cascade, Generation: 1},
		{TenantID: "foreign-tenant", UserID: subject, CascadeID: cascade, Generation: 1},
		{TenantID: tenant, UserID: subject, CascadeID: "AwMDAwMDAwMDAwMDAwMDAw", Generation: 1},
	} {
		if got, err := worker.Sweep(ctx, wrong, 1); err == nil || got != (LastLoginMethodSweepResult{}) {
			t.Fatal("mismatched original scope reached preference storage", err)
		}
	}
	for _, selection := range []struct {
		contract  kernel.StatusConsumerContract
		retention uint64
	}{{kernel.StatusConsumerContract{Version: 2, Fingerprint: contract.Fingerprint}, 7},
		{kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x42}}, 7}, {contract, 8}} {
		wrong, err := NewAnonymizedLastLoginMethodCleaner(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, selection.contract, selection.retention)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := wrong.Sweep(ctx, scope, 1); err == nil || got != (LastLoginMethodSweepResult{}) {
			t.Fatal("changed frozen contract or retention reached storage", err)
		}
	}
	// With the selected relation absent, success under hold proves the worker
	// does not inspect preference rows, even to determine whether any remain.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE session_store.last_login_methods RENAME TO held_last_login_methods`); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (LastLoginMethodSweepResult{State: LastLoginMethodsRetainedUnderHold}) {
		t.Fatal("hold did not preserve without reading optional storage", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE session_store.held_last_login_methods RENAME TO last_login_methods`); err != nil {
		t.Fatal(err)
	}
	if snapshot(allMethods) != beforeMethods || snapshot(retainedState) != beforeRetained {
		t.Fatal("denied or held cleanup changed preferences or lifecycle evidence")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold AND legal_hold_version=2`, tenant, subject); err != nil {
		t.Fatal("release only the disposable subject hold", err)
	}
	beforeRetained = snapshot(retainedState)
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE session_store.last_login_methods RENAME TO held_last_login_methods`); err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if got, err := worker.Sweep(ctx, scope, 1); !errors.As(err, &unavailable) || got != (LastLoginMethodSweepResult{}) {
		t.Fatal("absent opted-in table did not fail closed", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE session_store.held_last_login_methods RENAME TO last_login_methods`); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{0, 33} {
		var invalid identity.InvalidInputError
		if got, err := worker.Sweep(ctx, scope, limit); !errors.As(err, &invalid) || got != (LastLoginMethodSweepResult{}) {
			t.Fatal("unbounded sweep limit accepted", err)
		}
	}
	if snapshot(allMethods) != beforeMethods || snapshot(retainedState) != beforeRetained {
		t.Fatal("failed cleanup mutated original rows or lifecycle evidence")
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION session_store.reject_second_preference_delete()
 RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NULL; END$$;
 CREATE TRIGGER reject_second_preference_delete BEFORE DELETE ON session_store.last_login_methods
 FOR EACH ROW WHEN (OLD.namespace='b-observation') EXECUTE FUNCTION session_store.reject_second_preference_delete()`); err != nil {
		t.Fatal("install exact-count rollback fixture", err)
	}
	var conflict identity.ConflictError
	if got, err := worker.Sweep(ctx, scope, 2); !errors.As(err, &conflict) || got != (LastLoginMethodSweepResult{}) {
		t.Fatal("incomplete point delete exposed a partial removal count", err)
	}
	if snapshot(allMethods) != beforeMethods || snapshot(retainedState) != beforeRetained {
		t.Fatal("later point-delete refusal escaped atomic rollback")
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_second_preference_delete ON session_store.last_login_methods;
 DROP FUNCTION session_store.reject_second_preference_delete()`); err != nil {
		t.Fatal("restore exact preference deletion", err)
	}
	for pass, want := range []LastLoginMethodSweepResult{
		{Removed: 2, State: LastLoginMethodsRemaining},
		{Removed: 1, State: LastLoginMethodsDrained},
		{State: LastLoginMethodsDrained},
	} {
		if got, err := worker.Sweep(ctx, scope, 2); err != nil || got != want {
			t.Fatal("bounded pending preference cleanup or repeat failed", pass, err)
		}
		if pass == 0 {
			var remaining string
			if err := pool.Raw().QueryRow(ctx, `SELECT namespace FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2`, tenant, subject).Scan(&remaining); err != nil || remaining != "c-cleared" {
				t.Fatal("batch ignored namespace order or limit", err)
			}
		}
		if snapshot(retainedMethods) != beforeForeign || snapshot(retainedState) != beforeRetained {
			t.Fatal("cleanup changed another subject, command or lifecycle state")
		}
	}
	var remaining int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2`, tenant, subject).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("drained pending subject retained preference data", err)
	}
}
