//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeTrustedDeviceQueriesAndPopulatedExpansion(t *testing.T) {
	f, user, _ := newUserAnonymizeTrustedDeviceFixture(t, false, false)
	if _, err := f.pool.Raw().Exec(f.ctx, userAnonymizeTrustedDevicePlanSeedSQL); err != nil {
		t.Fatal("seed actual native populated issuance history", err)
	}
	scope, _, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	if _, err := f.pool.Raw().Exec(f.ctx, userAnonymizeTrustedDevicePlanAdmissionSQL, pgx.QueryExecModeSimpleProtocol, string(scope.CascadeID)); err != nil {
		t.Fatal("seed synthetic retained pending native admission records for guarded plan writes", err)
	}
	var beforeNode, afterNode uint32
	var before, after string
	const fingerprint = `SELECT relfilenode::oid,
 (SELECT md5(string_agg(to_jsonb(d)::text,'' ORDER BY tenant_id,user_id,device_id)) FROM identity_mfa.trusted_devices d)
 FROM pg_class WHERE oid='identity_mfa.trusted_devices'::regclass`
	if err := f.pool.Raw().QueryRow(f.ctx, fingerprint).Scan(&beforeNode, &before); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	installUserAnonymizeTrustedDeviceErasure(t, f, false)
	expansionElapsed := time.Since(started)
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT relfilenode::oid,
 (SELECT md5(string_agg((to_jsonb(d)-ARRAY['payload_erased_cascade_id','payload_erased_generation'])::text,'' ORDER BY tenant_id,user_id,device_id)) FROM identity_mfa.trusted_devices d)
 FROM pg_class WHERE oid='identity_mfa.trusted_devices'::regclass`).Scan(&afterNode, &after); err != nil || beforeNode != afterNode || before != after {
		t.Fatal("populated schema expansion rewrote the table or existing values", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.trusted_devices d
 SET state='revoked',version=CASE WHEN state='active' THEN version+1 ELSE version END,
 digest=NULL,continuation_scope_digest=NULL,session_digest=NULL,session_authority=NULL,
 payload_erased_cascade_id=translate(rtrim(encode(decode(md5(s.tenant_id||':'||s.user_id||':anonymize'),'hex'),'base64'),'='),'+/','-_'),payload_erased_generation=1
 FROM trusted_device_plan_seed s WHERE d.tenant_id=s.tenant_id AND d.device_id=s.device_id AND s.disposed;
 ANALYZE identity_mfa.trusted_devices; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;`); err != nil {
		t.Fatal("seed realistic mixed disposed/live index distribution", err)
	}
	var engine, columns, indexes string
	var subjects, hot, total, live, disposed, dense int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='trusted_devices'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename='trusted_devices'),
 (SELECT count(*) FROM identity.users WHERE user_id LIKE 'trusted-plan-user-%'),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-hot'),count(*),count(digest),
 count(*) FILTER(WHERE payload_erased_generation IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='tenant-hot' AND user_id='trusted-plan-user-1' AND payload_erased_generation IS NULL)
 FROM identity_mfa.trusted_devices`).Scan(&engine, &columns, &indexes, &subjects, &hot, &total, &live, &disposed, &dense); err != nil ||
		subjects != 6000 || hot != 4800 || total != 11999 || live != 6999 || disposed != 5000 || dense != 3000 {
		t.Fatal("plan distribution differed from declared native scale", subjects, hot, total, live, disposed, dense, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s subjects=%d hot-subjects=%d rows=%d live=%d disposed=%d dense-live=%d; metadata expansion + separate validation + concurrent index=%s, unchanged relfilenode=%d",
		engine, columns, indexes, subjects, hot, total, live, disposed, dense, expansionElapsed, beforeNode)
	t.Logf("exact native page SQL=%s; exact native point SQL=%s", userAnonymizeTrustedDevicePageSQL, userAnonymizeTrustedDeviceEraseSQL)
	t.Log("Synthetic custody/storage distribution, not public authentication/admission. Normal unforced planner, one connection, ANALYZE after one disposal pass, no cold-cache or concurrent load claim. One warmup discarded; three samples include complete native private page: readiness catalog probe + bounded page/journal probes + at most 64 guarded point writes. Begin/rollback, setup and diagnostics excluded. Writes are rolled back per sample; no production-throughput claim.")
	for _, target := range []struct {
		name, tenant, user string
		offset, rows       int
	}{
		{"dense-first", "tenant-hot", "trusted-plan-user-1", -1, 65},
		{"dense-middle", "tenant-hot", "trusted-plan-user-1", 1499, 65},
		{"dense-last", "tenant-hot", "trusted-plan-user-1", 2998, 1},
		{"dense-empty-tail", "tenant-hot", "trusted-plan-user-1", 2999, 0},
		{"hot-sparse", "tenant-hot", "trusted-plan-user-2", -1, 1},
		{"hot-disposed-only", "tenant-hot", "trusted-plan-user-3", -1, 0},
		{"cold-sparse", "tenant-1", "trusted-plan-user-4801", -1, 1},
		{"wrong-tenant", "tenant-1", "trusted-plan-user-1", -1, 0},
		{"absent-subject", "tenant-hot", "trusted-plan-user-absent", -1, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			cursor := ""
			cascade := "AQAAAAAAAAAAAAAAAAAAAA"
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT cascade_id FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND user_id=$2`, target.tenant, target.user).Scan(&cascade); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal(err)
			}
			if target.offset >= 0 {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT device_id FROM identity_mfa.trusted_devices
 WHERE tenant_id=$1 AND user_id=$2 AND payload_erased_generation IS NULL ORDER BY device_id OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
					t.Fatal(err)
				}
			}
			var samples []time.Duration
			for sample := 0; sample < 4; sample++ {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer tx.Rollback(context.Background())
					if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					page, err := eraseUserAnonymizeTrustedDevices(f.ctx, tx,
						kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user), CascadeID: identity.CascadeID(cascade), Generation: 1},
						UserAnonymizeTrustedDevicePage{After: mfa.TrustedDeviceID(cursor), Limit: 64})
					elapsed := time.Since(started)
					want := target.rows
					if want == 65 {
						want = 64
					}
					if err != nil || int(page.Erased) != want || page.More != (target.rows == 65) {
						t.Fatal("complete measured page lost bounded scoped behavior", page, err)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
						return
					}
					// Measure the original page distribution, not the page just erased.
					if err := tx.Rollback(f.ctx); err != nil {
						t.Fatal(err)
					}
					tx, err = f.pool.Raw().Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer tx.Rollback(context.Background())
					values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, cursor, int32(65))
					t.Logf("page native bindings string,string,string,int32 OIDs=%v formats=%v; values withheld", oids, formats)
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTrustedDevicePageSQL, values, oids, formats, target.rows, 65, 65)
					if page.Erased > 0 {
						values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, string(page.NextAfter), cascade, "1")
						t.Logf("point native bindings string,string,string,string,string OIDs=%v formats=%v; values withheld", oids, formats)
						privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTrustedDeviceEraseSQL, values, oids, formats, 0, 1, 1)
					}
				}()
			}
			t.Logf("complete private page warm client samples=%v", samples)
		})
	}
}

const userAnonymizeTrustedDevicePlanSeedSQL = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,'trusted-plan-user-'||n::text,'active',1 FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'trusted-plan-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims WHERE purpose='identity.password.signup' AND tenant_id<>'tenant-a';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup' FROM identity.users WHERE user_id LIKE 'trusted-plan-user-%';
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),tenant_id,'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'trusted-plan-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims WHERE purpose='identity.mfa.enable' AND tenant_id<>'tenant-a';
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),'base64'),'='),'+/','-_'),
 3,1,1,'SHA1',6,30,1,'synthetic issuer',decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz FROM identity.users WHERE user_id LIKE 'trusted-plan-user-%';
CREATE TABLE public.trusted_device_plan_seed AS
 SELECT tenant_id,user_id,tenant_id||':'||user_id||':device' seed,
 substring(user_id FROM '[0-9]+$')::integer%3=0 disposed FROM identity.users
 WHERE user_id LIKE 'trusted-plan-user-%' AND user_id<>'trusted-plan-user-1'
 UNION ALL SELECT 'tenant-hot','trusted-plan-user-1','dense-device:'||n::text,n%2=0 FROM generate_series(1,6000) n;
ALTER TABLE trusted_device_plan_seed ADD COLUMN device_id text;
UPDATE trusted_device_plan_seed SET device_id=translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.totp-verify',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM trusted_device_plan_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.totp-verify','committed',1,1,decode(repeat('01',16),'hex'),now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM trusted_device_plan_seed;
INSERT INTO identity_mfa.trusted_devices
 (tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,primary_command_id,continuation_id,continuation_scope_digest,continuation_version,session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
 SELECT tenant_id,user_id,device_id,'synthetic-deployment',CASE WHEN disposed THEN 'revoked' ELSE 'active' END,1,1,sha256(convert_to(seed,'UTF8')),
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-02T00:00:00Z'::timestamptz,
 translate(rtrim(encode(decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),'base64'),'='),'+/','-_'),1,7,decode(md5(seed),'hex'),'identity.mfa.totp-verify',device_id,device_id,sha256(convert_to(seed,'UTF8')),1,'synthetic_session',device_id,1,device_id,1,1,sha256(convert_to(seed,'UTF8')),
 jsonb_build_object('synthetic',repeat('x',512)) FROM trusted_device_plan_seed;`

// These are schema-valid native retention records for SQL/guard measurement,
// not forged public coordinator inputs or administrator-authentication proof.
const userAnonymizeTrustedDevicePlanAdmissionSQL = `UPDATE identity.users SET
 status='suspended',version=2,authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE user_id LIKE 'trusted-plan-user-%';
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':anonymize'),'hex'),tenant_id,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'trusted-plan-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT decode(md5(tenant_id||':'||user_id||':anonymize'),'hex'),tenant_id,'identity.user.anonymize','committed',1,1,decode(repeat('01',16),'hex'),now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM identity.users WHERE user_id LIKE 'trusted-plan-user-%';
INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,user_id,command_key,operation,generation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT u.tenant_id,translate(rtrim(encode(decode(md5(u.tenant_id||':'||u.user_id||':anonymize'),'hex'),'base64'),'='),'+/','-_'),u.user_id,
 decode(md5(u.tenant_id||':'||u.user_id||':anonymize'),'hex'),'identity.user.anonymize',1,a.manifest_version,a.manifest_fingerprint,
 1,2,1,2,1,2,false,1,a.retention_policy_version,md5(u.tenant_id||':'||u.user_id||':event'),'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM identity.users u CROSS JOIN identity.user_anonymize_cascades a WHERE u.user_id LIKE 'trusted-plan-user-%' AND a.cascade_id=$1;
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT a.tenant_id,a.cascade_id,1,m.ordinal,m.consumer_id,m.contract_version,m.contract_fingerprint
 FROM identity.user_anonymize_cascades a CROSS JOIN identity.user_anonymize_consumers m
 WHERE a.user_id LIKE 'trusted-plan-user-%' AND m.cascade_id=$1 AND m.consumer_id='identity/mfa';`
