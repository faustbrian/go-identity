//go:build integration

package postgres

import (
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAnonymizedSessionAccountMemberCleanerExactSubjectBoundedDrain(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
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
		AccountSetMigrationSource{Schema: "session_store", Version: 138},
		AccountSetEffectMigrationSource{Schema: "session_store", Version: 139},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install actual native account-set dependencies", err)
			}
		}
	}

	const tenant, subject = "account-member-tenant", "target"
	const cascade = "AgICAgICAgICAgICAgICAg"
	const event = "04bb28b72e0979cb0af85f72f0e1c515c40346d80896f9371902d39005978389"
	for _, row := range []struct{ tenant, user, session string }{
		{tenant, subject, "a-target"},
		{tenant, "other-a", "a-survivor"},
		{tenant, subject, "b-target"},
		{tenant, "other-b", "b-survivor"},
		{tenant, subject, "c-target"},
		{tenant, "other-d", "d-survivor"},
		{"foreign-tenant", subject, "a-target"},
	} {
		storeAnonymizedSessionPayload(t, ctx, pool, row.tenant, row.user, row.session, "active")
	}
	// These are disposable coordinator-output fixtures, not a second admission
	// engine. Kernel integration tests own authenticated cascade admission.
	const seedAdmission = `UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,
 privacy_disposition='anonymization-pending',legal_hold=true,legal_hold_version=2
 WHERE tenant_id='account-member-tenant' AND user_id='target';
WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(repeat('01',16),'hex'),'account-member-tenant','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim;`
	if _, err := pool.Raw().Exec(ctx, seedAdmission); err != nil {
		t.Fatal("seed committed subject and retained command", err)
	}
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x41}}
	const seedCascade = `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('account-member-tenant',$1,1,'target',decode(repeat('01',16),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('01',32),'hex'),1,2,1,2,1,2,true,2,7,$2,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending')
 RETURNING tenant_id,cascade_id,generation
) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'identity/session',1,$3 FROM admitted`
	if _, err := pool.Raw().Exec(ctx, seedCascade, cascade, event, contract.Fingerprint[:]); err != nil {
		t.Fatal("seed exact frozen consumer row", err)
	}
	const seedSets = `INSERT INTO session_store.session_account_sets
 (tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at,active_session_id)
 SELECT tenant_id,container_id,'https://identity.example','identity-service',7,1,decode(repeat('07',32),'hex'),
 '2026-01-01T12:00:00.000000000Z','2099-01-01T13:00:00.000000000Z',active_session_id
 FROM (VALUES
 ('account-member-tenant','a-account-container','a-target'),
 ('account-member-tenant','b-account-container','b-survivor'),
 ('account-member-tenant','c-account-container','c-target'),
 ('account-member-tenant','d-account-container','d-survivor'),
 ('foreign-tenant','a-account-container','a-target')) v(tenant_id,container_id,active_session_id);
INSERT INTO session_store.session_account_members(tenant_id,container_id,slot,session_id,family_id,user_id)
 SELECT tenant_id,container_id,slot::smallint,session_id,session_id||'-family',user_id
 FROM (VALUES
 ('account-member-tenant','a-account-container',1,'a-target','target'),
 ('account-member-tenant','a-account-container',2,'a-survivor','other-a'),
 ('account-member-tenant','b-account-container',1,'b-target','target'),
 ('account-member-tenant','b-account-container',2,'b-survivor','other-b'),
 ('account-member-tenant','c-account-container',1,'c-target','target'),
 ('account-member-tenant','d-account-container',1,'d-survivor','other-d'),
 ('foreign-tenant','a-account-container',1,'a-target','target')) v(tenant_id,container_id,slot,session_id,user_id);
INSERT INTO session_store.session_account_set_effects(tenant_id,command_id,binding_digest)
 VALUES('account-member-tenant','retained-account-command',decode(repeat('08',32),'hex'));`
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, seedSets); err != nil {
		t.Fatal("seed native sets and deferred active-member references", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit genuine active-member references", err)
	}

	snapshot := func(query string) string {
		t.Helper()
		var result string
		if err := pool.Raw().QueryRow(ctx, query).Scan(&result); err != nil {
			t.Fatal("snapshot exact native fixture state", err)
		}
		return result
	}
	const allSets = `SELECT jsonb_build_object(
 'sets',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,container_id) FROM session_store.session_account_sets p),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,container_id,slot) FROM session_store.session_account_members m))::text`
	const retainedState = `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM session_store.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM session_store.families f),
 'labels',(SELECT jsonb_agg(to_jsonb(l) ORDER BY tenant_id,session_id) FROM session_store.session_labels l),
 'digests',(SELECT jsonb_agg(to_jsonb(d) ORDER BY tenant_id,digest_version,digest) FROM session_store.token_claims d),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c),
 'effects',(SELECT jsonb_agg(to_jsonb(e) ORDER BY tenant_id,command_id) FROM session_store.session_account_set_effects e),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c))::text`
	beforeSets, beforeRetained := snapshot(allSets), snapshot(retainedState)
	worker, err := NewAnonymizedSessionAccountMemberCleaner(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, contract, 7)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	stale := scope
	stale.Generation++
	if got, err := worker.Sweep(ctx, stale, 1); err == nil || got != (AccountMemberSweepResult{}) {
		t.Fatal("stale generation reached native account memberships", got, err)
	}
	foreign := scope
	foreign.UserID = "other-a"
	if got, err := worker.Sweep(ctx, foreign, 1); err == nil || got != (AccountMemberSweepResult{}) {
		t.Fatal("cascade admitted a different subject", got, err)
	}
	if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (AccountMemberSweepResult{State: AccountMembersRetainedUnderHold}) {
		t.Fatal("held membership sweep did not report retained without removal", got, err)
	}
	if snapshot(allSets) != beforeSets || snapshot(retainedState) != beforeRetained {
		t.Fatal("stale, foreign or held sweep changed native state")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold AND legal_hold_version=2`, tenant, subject); err != nil {
		t.Fatal("release only the exact disposable hold", err)
	}
	beforeRetained = snapshot(retainedState)
	if got, err := worker.Sweep(ctx, stale, 1); err == nil || got != (AccountMemberSweepResult{}) {
		t.Fatal("stale generation reached unheld memberships", got, err)
	}
	if snapshot(allSets) != beforeSets || snapshot(retainedState) != beforeRetained {
		t.Fatal("stale unheld sweep changed native state")
	}
	if got, err := worker.Sweep(ctx, scope, 1); err == nil || got != (AccountMemberSweepResult{}) || snapshot(allSets) != beforeSets {
		t.Fatal("absent subject index permitted account membership cleanup", got, err)
	}
	steps, err := (UserAnonymizeAccountMemberMigrationSource{Schema: "session_store", Version: 140}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the actual native subject index", err)
	}
	var ready bool
	if err := pool.Raw().QueryRow(ctx, accountMemberSweepIndexReadySQL, "session_store.session_account_subject_order", "session_store.session_account_members").Scan(&ready); err != nil || !ready {
		var keys, ordering, collations, cCollation string
		_ = pool.Raw().QueryRow(ctx, `SELECT indkey::text,indoption::text,indcollation::text,'pg_catalog."C"'::regcollation::oid::text
 FROM pg_index WHERE indexrelid='session_store.session_account_subject_order'::regclass`).Scan(&keys, &ordering, &collations, &cCollation)
		t.Fatal("runtime does not recognize the installed index", ready, keys, ordering, collations, cCollation, err)
	}
	const setBVersion = `UPDATE session_store.session_account_sets SET set_version=$2::text::numeric
 WHERE tenant_id=$1 AND container_id='b-account-container'`
	if _, err := pool.Raw().Exec(ctx, setBVersion, tenant, "18446744073709551615"); err != nil {
		t.Fatal("set saturated version for the second parent in this batch", err)
	}
	saturated := snapshot(allSets)
	if got, err := worker.Sweep(ctx, scope, 2); err == nil || got != (AccountMemberSweepResult{}) || snapshot(allSets) != saturated {
		t.Fatal("the second parent's saturated version did not roll back the entire batch", got, err)
	}
	if _, err := pool.Raw().Exec(ctx, setBVersion, tenant, "7"); err != nil || snapshot(allSets) != beforeSets {
		t.Fatal("restore only the disposable saturated version fixture", err)
	}

	const unchangedScope = `SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,container_id) FROM session_store.session_account_sets p
 WHERE tenant_id<>'account-member-tenant' OR container_id='d-account-container'),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,container_id,slot) FROM session_store.session_account_members m
 WHERE tenant_id<>'account-member-tenant' OR user_id<>'target'))::text`
	beforeUnrelated := snapshot(unchangedScope)
	const parentCustody = `SELECT jsonb_agg(to_jsonb(p)-'set_version'-'active_session_id' ORDER BY container_id)::text
 FROM session_store.session_account_sets p WHERE tenant_id='account-member-tenant' AND container_id IN ('a-account-container','b-account-container')`
	beforeCustody := snapshot(parentCustody)
	for pass, want := range []struct {
		result                             AccountMemberSweepResult
		aVersion, bVersion, firstRemaining string
		members, lastParent                int
	}{
		{AccountMemberSweepResult{Removed: 1, State: AccountMembersRemaining}, "8", "7", "b-target", 2, 1},
		{AccountMemberSweepResult{Removed: 1, State: AccountMembersRemaining}, "8", "8", "c-target", 1, 1},
		{AccountMemberSweepResult{Removed: 1, State: AccountMembersDrained}, "8", "8", "", 0, 0},
		{AccountMemberSweepResult{State: AccountMembersDrained}, "8", "8", "", 0, 0},
	} {
		if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != want.result {
			t.Fatal("bounded sweep did not drain exactly one admitted membership", pass, got, err)
		}
		var aVersion, bVersion, aActive, bActive, remainingSession string
		var members, lastParent int
		err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT set_version::text FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id='a-account-container'),
 (SELECT set_version::text FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id='b-account-container'),
 (SELECT COALESCE(active_session_id,'') FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id='a-account-container'),
 (SELECT COALESCE(active_session_id,'') FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id='b-account-container'),
 (SELECT count(*) FROM session_store.session_account_members WHERE tenant_id=$1 AND user_id=$2),
 (SELECT COALESCE(min(session_id),'') FROM session_store.session_account_members WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id='c-account-container')`, tenant, subject).
			Scan(&aVersion, &bVersion, &aActive, &bActive, &members, &remainingSession, &lastParent)
		if err != nil || aVersion != want.aVersion || bVersion != want.bVersion || aActive != "" || bActive != "b-survivor" || members != want.members || remainingSession != want.firstRemaining || lastParent != want.lastParent {
			t.Fatal("sweep lost container order, one-step CAS, active-member custody or final-parent cleanup", pass, aVersion, bVersion, aActive, bActive, members, remainingSession, lastParent, err)
		}
		if snapshot(parentCustody) != beforeCustody || snapshot(unchangedScope) != beforeUnrelated || snapshot(retainedState) != beforeRetained {
			t.Fatal("sweep changed retained parent custody, another subject or command/session history", pass)
		}
	}
}
