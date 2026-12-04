//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeCascadeMigrationNative(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	fence := UserAnonymizeFenceMigrationSource{Base: base, Version: 12, ValidationVersion: 13}
	installUnlinkPreparationHistory(t, ctx, pool, fence)
	spec := anonymizationProofIntent()
	const createUser = `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,legal_hold,legal_hold_version)
 VALUES($1,$2,'active',3,5,7,true,9)`
	if _, err := pool.Raw().Exec(ctx, createUser, string(spec.Binding.TenantID), string(spec.Binding.UserID)); err != nil {
		t.Fatal("seed pre-existing held account", err)
	}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 14})
	var status, disposition string
	var hold bool
	if err := pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition,legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`,
		string(spec.Binding.TenantID), string(spec.Binding.UserID)).Scan(&status, &disposition, &hold); err != nil || status != "active" || disposition != "idle" || !hold {
		t.Fatal("migration changed previously held account", err)
	}
	readCounts := func() (int, int) {
		t.Helper()
		var cascades, consumers int
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.user_anonymize_cascades),
 (SELECT count(*) FROM identity.user_anonymize_consumers)`).Scan(&cascades, &consumers); err != nil {
			t.Fatal("read isolated cascade and consumer counts", err)
		}
		return cascades, consumers
	}
	if c, o := readCounts(); c != 0 || o != 0 {
		t.Fatalf("migration backfilled admission: %d cascades, %d owners", c, o)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	// This directly exercises relational custody in the disposable fixture;
	// command authorization, event creation and writes belong to native Work.
	seedCommand := func(tenant string, id []byte) {
		t.Helper()
		if _, err := tx.Exec(ctx, `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex')) RETURNING command_id,tenant_id,purpose
) INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claimed`,
			id, tenant, spec.Binding.OperationID); err != nil {
			t.Fatal("seed original journal custody", err)
		}
	}
	key, err := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	seedCommand(string(spec.Binding.TenantID), key)
	contracts := testUserAnonymizeContracts()
	manifestDigest, err := UserAnonymizeConsumerManifestDigest(contracts)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	const cascadeID = "AgICAgICAgICAgICAgICAg"
	if _, err := tx.Exec(ctx, `INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
  before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
  legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES($1,$2,1,$3,$4,$5,$6,$7,3,4,5,6,7,8,true,9,11,'fixture-event','identity.anonymization_requested.v1',1,
 now(),now()+interval '1 hour','pending')`, string(spec.Binding.TenantID), cascadeID, string(spec.Binding.UserID), key,
		spec.Binding.OperationID, identity.UserAnonymizeManifestVersion, manifestDigest[:]); err != nil {
		t.Fatal("persist original pending held generation", err)
	}
	const addOwners = `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT $1,$2,$3,ordinality-1,row->>'consumer_id',(row->>'contract_version')::bigint,decode(row->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($4::text::jsonb) WITH ORDINALITY AS owner(row,ordinality)`
	if tag, err := tx.Exec(ctx, addOwners, string(spec.Binding.TenantID), cascadeID, 1, snapshot); err != nil || tag.RowsAffected() != 28 {
		t.Fatal("persist the exact consumer snapshot", err)
	}
	// A different tenant or generation cannot attach consumers to this cascade.
	for _, variant := range []struct {
		tenant     string
		generation int
	}{
		{"other-tenant", 1}, {string(spec.Binding.TenantID), 2},
	} {
		nested, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = nested.Exec(ctx, addOwners, variant.tenant, cascadeID, variant.generation, snapshot)
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23503" {
			t.Fatal("other scope attached to the original generation", err)
		}
		if err := nested.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if c, o := readCounts(); c != 0 || o != 0 {
		t.Fatalf("rollback left %d cascades, %d owners", c, o)
	}
}
