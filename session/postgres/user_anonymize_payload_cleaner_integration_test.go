//go:build integration

package postgres

import (
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAnonymizedSessionPayloadCleanerHonorsLockedHold(t *testing.T) {
	testAdmittedSessionPayloadDisposition(t, false)
}

func TestBearerAliasAnonymizationDispositionHonorsLockedHold(t *testing.T) {
	testAdmittedSessionPayloadDisposition(t, true)
}

func testAdmittedSessionPayloadDisposition(t *testing.T, withBearerAliases bool) {
	ctx, pool, repo := anonymizedSessionPayloadDatabase(t)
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
	for _, migration := range history[len(installed):] {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install native anonymization suffix", err)
		}
	}
	const tenant, subject = "payload-tenant", "target"
	const cascade = "AgICAgICAgICAgICAgICAg"
	const event = "04bb28b72e0979cb0af85f72f0e1c515c40346d80896f9371902d39005978389"
	payload := storeAnonymizedSessionPayload(t, ctx, pool, tenant, subject, "target-live-session", "active")
	if withBearerAliases {
		history, err := (BearerAliasMigrationSource{Schema: "session_store", Version: 35}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
		for _, seed := range []string{"own-a", "own-b", "own-c"} {
			seedBearerAliasDispositionPayload(t, ctx, pool, tenant, subject, payload.SessionID, seed)
		}
		seedBearerAliasDispositionPayload(t, ctx, pool, tenant, "other", payload.SessionID, "other-user")
		seedBearerAliasDispositionPayload(t, ctx, pool, "other-tenant", subject, payload.SessionID, "other-tenant")
	}
	// This fixture represents the already committed coordinator output. The
	// kernel integration separately establishes actual authenticated admission.
	const seed = `UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,
 privacy_disposition='anonymization-pending',legal_hold=true,legal_hold_version=2 WHERE tenant_id='payload-tenant' AND user_id='target';
WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(repeat('01',16),'hex'),'payload-tenant','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim;`
	if _, err := pool.Raw().Exec(ctx, seed); err != nil {
		t.Fatal("seed committed subject and command shape", err)
	}
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x41}}
	const retained = `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('payload-tenant',$1,1,'target',decode(repeat('01',16),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('01',32),'hex'),1,2,1,2,1,2,true,2,7,$2,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending')
 RETURNING tenant_id,cascade_id,generation
) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'identity/session',1,$3 FROM admitted`
	if _, err := pool.Raw().Exec(ctx, retained, cascade, event, contract.Fingerprint[:]); err != nil {
		t.Fatal("seed exact frozen consumer row", err)
	}
	worker, err := NewAnonymizedSessionPayloadCleaner(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, contract, 7)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	wrong := scope
	wrong.Generation++
	if got, err := worker.Sweep(ctx, wrong, 1); err == nil || got != (SessionPayloadSweepResult{}) {
		t.Fatal("foreign generation reached the session payload", err)
	}
	if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (SessionPayloadSweepResult{State: SessionPayloadsRetainedUnderHold}) {
		t.Fatal("held payload sweep did not report retained without removal", err)
	}
	if _, err := repo.Get(ctx, tenant, payload.SessionID); err != nil {
		t.Fatal("held payload was changed", err)
	}
	if withBearerAliases {
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.bearer_alias_payloads`).Scan(&count); err != nil || count != 5 {
			t.Fatal("held alias lookup payload changed", count, err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold AND legal_hold_version=2`, tenant, subject); err != nil {
		t.Fatal("release only the exact disposable hold", err)
	}
	expectedState := SessionPayloadsDrained
	if withBearerAliases {
		expectedState = SessionPayloadsRemaining
	}
	if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (SessionPayloadSweepResult{Removed: 1, State: expectedState}) {
		t.Fatal("unheld worker did not drain the original payload", err)
	}
	if withBearerAliases {
		for batch := range 3 {
			state := SessionPayloadsRemaining
			if batch == 2 {
				state = SessionPayloadsDrained
			}
			if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (SessionPayloadSweepResult{Removed: 1, State: state}) {
				t.Fatal("alias and source did not share bounded admitted cap", batch, got, err)
			}
		}
		var own, foreign, effects int
		if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM session_store.bearer_alias_payloads WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM session_store.bearer_alias_payloads),
(SELECT count(*) FROM session_store.bearer_aliases)`, tenant, subject).Scan(&own, &foreign, &effects); err != nil || own != 0 || foreign != 2 || effects != 5 {
			t.Fatal("admitted alias disposition crossed scope or erased effect commitments", own, foreign, effects, err)
		}
	}
	if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (SessionPayloadSweepResult{State: SessionPayloadsDrained}) {
		t.Fatal("repeat sweep recreated or removed another payload", err)
	}
	var retired, pending bool
	if err := pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM session_store.token_claims WHERE tenant_id=$1 AND session_id=$2 AND retired),
 EXISTS(SELECT 1 FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$3 AND state='pending')`,
		tenant, payload.SessionID, cascade).Scan(&retired, &pending); err != nil || !retired || !pending {
		t.Fatal("payload sweep lost the terminal digest or completed the account cascade", err)
	}
}
