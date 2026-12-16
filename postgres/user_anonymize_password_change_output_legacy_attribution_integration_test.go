//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordChangeOutputLegacyAttributionNativePendingRetry(t *testing.T) {
	f := passwordChangeOutputLegacyAttributionDatabase(t)
	before := f.snapshot(t, f.native.pool.Raw())
	tx := f.native.begin(t)
	got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(f.native.ctx, tx, f.scope, f.original, f.selection)
	if err != nil || got != UserAnonymizePasswordChangeOutputLegacyAttributionStaged {
		t.Fatal("legitimate pre-expansion pending output could not be attributed", err)
	}
	f.assertOriginal(t, tx, true)
	if f.snapshot(t, tx) != before {
		t.Fatal("attribution changed original output, pending execution, input, admission or a sibling")
	}
	if err := tx.Rollback(f.native.ctx); err != nil {
		t.Fatal(err)
	}
	f.assertOriginal(t, f.native.pool.Raw(), false)
	for range 2 {
		tx = f.native.begin(t)
		got, err = StageUserAnonymizePasswordChangeOutputLegacyAttribution(f.native.ctx, tx, f.scope, f.original, f.selection)
		if err != nil || got != UserAnonymizePasswordChangeOutputLegacyAttributionStaged {
			t.Fatal("exact legacy attribution retry did not retain original custody", err)
		}
		if err := tx.Commit(f.native.ctx); err != nil {
			t.Fatal(err)
		}
		f.assertOriginal(t, f.native.pool.Raw(), true)
		if f.snapshot(t, f.native.pool.Raw()) != before {
			t.Fatal("committed legacy attribution or retry changed anything except the original subject column")
		}
	}
}

func TestUserAnonymizePasswordChangeOutputLegacyAttributionNativeHoldPreservesCustody(t *testing.T) {
	f := passwordChangeOutputLegacyAttributionDatabase(t)
	if _, err := f.native.pool.Raw().Exec(f.native.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot(t, f.native.pool.Raw())
	tx := f.native.begin(t)
	got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(f.native.ctx, tx, f.scope, f.original, f.selection)
	if err != nil || got != UserAnonymizePasswordChangeOutputLegacyAttributionHeld {
		t.Fatal("current preservation hold did not withhold legacy attribution", err)
	}
	if err := tx.Commit(f.native.ctx); err != nil || f.snapshot(t, f.native.pool.Raw()) != before {
		t.Fatal("held attribution changed original custody or admission", err)
	}
	f.assertOriginal(t, f.native.pool.Raw(), false)
	if _, err := f.native.pool.Raw().Exec(f.native.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3
 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	tx = f.native.begin(t)
	if got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(f.native.ctx, tx, f.scope, f.original, f.selection); err != nil || got != UserAnonymizePasswordChangeOutputLegacyAttributionStaged {
		t.Fatal("released hold did not permit the same original native attribution", err)
	}
}

func TestUserAnonymizePasswordChangeOutputLegacyAttributionNativeUnknownOriginalIsNotClear(t *testing.T) {
	f := passwordChangeOutputLegacyAttributionDatabase(t)
	unknown, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range []identity.CommandID{unknown, f.sibling} {
		before := f.snapshot(t, f.native.pool.Raw())
		tx := f.native.begin(t)
		got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(f.native.ctx, tx, f.scope, original, f.selection)
		if got != 0 || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("missing or differently owned original became attribution or absence", err)
		}
		if err := tx.Rollback(f.native.ctx); err != nil || f.snapshot(t, f.native.pool.Raw()) != before {
			t.Fatal("unavailable original changed existing legacy custody", err)
		}
		f.assertOriginal(t, f.native.pool.Raw(), false)
	}
}

type passwordChangeOutputLegacyAttributionFixture struct {
	native    passwordChangeOutputRetentionFixture
	scope     UserAnonymizeCascadeScope
	selection UserAnonymizePasswordChangeOutputSelection
	original  identity.CommandID
	sibling   identity.CommandID
	key       []byte
}

type passwordChangeOutputLegacyAttributionReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func passwordChangeOutputLegacyAttributionDatabase(t *testing.T) passwordChangeOutputLegacyAttributionFixture {
	t.Helper()
	f := passwordChangeOutputLegacyAttributionFixture{native: passwordChangeOutputRetentionDatabase(t)}
	for _, subject := range []string{"active-user", "writer-first"} {
		request, reservation, owner := f.native.reserve(t, subject)
		tx := f.native.begin(t)
		f.native.lockWriter(t, tx, request, subject)
		if err := retainJournalPreparation(f.native.ctx, tx, request, reservation, owner, []byte("synthetic-regular-pre-expansion-output")); err != nil {
			t.Fatal("ordinary pre-expansion native writer failed", err)
		}
		if err := tx.Commit(f.native.ctx); err != nil {
			t.Fatal(err)
		}
		if subject == "active-user" {
			f.original = request.commandID
			f.key, _ = base64.RawURLEncoding.DecodeString(string(request.commandID))
		} else {
			f.sibling = request.commandID
		}
	}
	installUnlinkPreparationHistory(t, f.native.ctx, f.native.pool, UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource{
		Base: passwordChangeOutputLegacyAttributionHistory(t), Version: 28,
	})
	marker := make([]byte, 16)
	for i := range marker {
		marker[i] = 2
	}
	markerID := identity.CommandID(base64.RawURLEncoding.EncodeToString(marker))
	f.scope = UserAnonymizeCascadeScope{TenantID: "output-retention", UserID: "active-user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	contracts := testUserAnonymizeContracts()
	f.selection = UserAnonymizePasswordChangeOutputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	// This is the existing native pending-consumer fixture, not execution of
	// an anonymization request. The original password writer above is real;
	// no replacement or terminal command is fabricated for its pending output.
	if _, err := f.native.pool.Raw().Exec(f.native.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'output-retention','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,'output-retention','identity.user.anonymize','committed',1,1,$1,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now());
UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE tenant_id='output-retention' AND user_id='active-user';
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('output-retention',$2,1,'active-user',$1,'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$3,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT 'output-retention',$2,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($4::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);`,
		pgx.QueryExecModeSimpleProtocol, marker, string(f.scope.CascadeID), lifecycleEventID(markerID, 0), manifest); err != nil {
		t.Fatal("populate exact local pending admission without changing original execution custody", err)
	}
	f.assertOriginal(t, f.native.pool.Raw(), false)
	return f
}

func (f passwordChangeOutputLegacyAttributionFixture) assertOriginal(t *testing.T, q passwordChangeOutputLegacyAttributionReader, attributed bool) {
	t.Helper()
	var subject *string
	var pending, retained, originalGeneration bool
	if err := q.QueryRow(f.native.ctx, `SELECT password_change_output_subject_id,state='pending',preparation_ciphertext IS NOT NULL,
 preparation_started_generation=preparation_ciphertext_generation
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.password.change' AND command_id=$2`, string(f.scope.TenantID), f.key).
		Scan(&subject, &pending, &retained, &originalGeneration); err != nil || !pending || !retained || !originalGeneration ||
		attributed && (subject == nil || *subject != string(f.scope.UserID)) || !attributed && subject != nil {
		t.Fatal("legacy attribution changed original pending output or its exact subject", err)
	}
}

func (f passwordChangeOutputLegacyAttributionFixture) snapshot(t *testing.T, q passwordChangeOutputLegacyAttributionReader) string {
	t.Helper()
	var snapshot string
	if err := q.QueryRow(f.native.ctx, `SELECT jsonb_build_object(
 'commands',(SELECT jsonb_agg(CASE WHEN command_id=$1 THEN to_jsonb(c)-'password_change_output_subject_id' ELSE to_jsonb(c) END ORDER BY command_id) FROM identity.commands c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id) FROM identity.request_key_mappings m),
 'claims',(SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades a),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers m))::text`, f.key).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
