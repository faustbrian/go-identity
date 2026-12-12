//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSCIMStandaloneTerminalPreconditionPreparationStorage(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	keys := RequestKeyMigrationSource{Base: accounts, Version: 13}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 14}
	disposition := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 15, ValidationVersion: 16}
	provenance := SCIMStandalonePreparationProvenanceMigrationSource{Base: disposition, Version: 17, ValidationVersion: 18, IndexVersion: 19}
	predecessor := SCIMStandaloneUnstartedPreparationMigrationSource{Base: provenance, Version: 20, ValidationVersion: 21}
	history, err := predecessor.Load(ctx)
	if err != nil {
		t.Fatal("load the real predecessor history", err)
	}
	for _, migration := range history {
		if migration.Version() <= 12 {
			continue
		}
		if migration.TransactionMode() == migrations.TransactionModeNone {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install nontransactional predecessor phase", migration.Name(), err)
			}
			continue
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install transactional predecessor phase", migration.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	namespace := "scim-" + strings.Repeat("d", 42) + "A-managed-patch-v1"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 VALUES($1,decode(repeat('01',32),'hex'))`, namespace); err != nil {
		t.Fatal(err)
	}
	// These are storage fixtures, not a provisioning execution or deletion Work.
	// The native codec owns the original scope/result. Ciphertext and plan bytes
	// are custody sentinels only: the separate native reader/SCIM fixture owns
	// their authentication, complete frozen-plan validation and current authority.
	target := seedSCIMTerminalPreparationStorage(t, ctx, pool, namespace, 1, "aborted", "conflict", FeatureFailurePrecondition, true)
	refused := []struct {
		name     string
		original scimTerminalPreparationStorageOriginal
	}{
		{"other typed conflict", seedSCIMTerminalPreparationStorage(t, ctx, pool, namespace, 2, "aborted", "conflict", FeatureFailureConflict, true)},
		{"untyped dependency abort", seedSCIMTerminalPreparationStorage(t, ctx, pool, namespace, 3, "aborted", "dependency-failure", 0, true)},
		{"unknown legacy provenance", seedSCIMTerminalPreparationStorage(t, ctx, pool, namespace, 4, "aborted", "conflict", FeatureFailurePrecondition, false)},
		{"pending original", seedSCIMTerminalPreparationStorage(t, ctx, pool, namespace, 5, "pending", "", 0, true)},
	}
	selected := seedSCIMTerminalPreparationDisposal(t, ctx, pool, 10, "tenant-a")
	foreign := seedSCIMTerminalPreparationDisposal(t, ctx, pool, 11, "tenant-b")
	before := snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw)

	t.Run("predecessor refuses the typed terminal original", func(t *testing.T) {
		_, err := pool.Raw().Exec(ctx, eraseSCIMStandalonePatchMappingSQL, target.raw, selected, string(target.binding.TenantID))
		requireSCIMTerminalPreparationStorageRefusal(t, err)
		assertSCIMTerminalPreparationStorageUnchanged(t, before, snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw))
	})

	upgraded, err := (SCIMStandaloneTerminalPreconditionPreparationMigrationSource{Base: predecessor, Version: 22}).Load(ctx)
	if err != nil || len(upgraded) != len(history)+1 {
		t.Fatal("load the additive terminal-precondition guard", err)
	}
	step := upgraded[len(history)]
	t.Run("installation requires the enabled predecessor guard", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `ALTER TABLE identity.request_key_mappings DISABLE TRIGGER request_key_mapping_preparation_guard`); err != nil {
			t.Fatal("prepare rollback-only missing-predecessor fixture", err)
		}
		_, err = tx.Exec(ctx, step.UpSQL())
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55000" {
			t.Fatal("terminal installation did not refuse its disabled installed predecessor guard", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		assertSCIMTerminalPreparationStorageUnchanged(t, before, snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw))
	})
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("install the additive terminal guard", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertSCIMTerminalPreparationStorageUnchanged(t, before, snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw))
	probeSCIMStandaloneTerminalPreconditionPointPlan(t, ctx, pool, namespace, target.raw, selected)
	assertSCIMTerminalPreparationStorageUnchanged(t, before, snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw))

	for _, test := range refused {
		t.Run(test.name, func(t *testing.T) {
			_, err := pool.Raw().Exec(ctx, eraseSCIMStandalonePatchMappingSQL, test.original.raw, selected, string(test.original.binding.TenantID))
			requireSCIMTerminalPreparationStorageRefusal(t, err)
			assertSCIMTerminalPreparationStorageUnchanged(t, before, snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw))
		})
	}
	t.Run("disposal belongs to another tenant", func(t *testing.T) {
		_, err := pool.Raw().Exec(ctx, eraseSCIMStandalonePatchMappingSQL, target.raw, foreign, string(target.binding.TenantID))
		requireSCIMTerminalPreparationStorageRefusal(t, err)
		assertSCIMTerminalPreparationStorageUnchanged(t, before, snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw))
	})
	for _, commit := range []bool{false, true} {
		name := "exact erasure rolls back with its marker"
		if commit {
			name = "exact erasure preserves original terminal custody"
		}
		t.Run(name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			tag, err := tx.Exec(ctx, eraseSCIMStandalonePatchMappingSQL, target.raw, selected, string(target.binding.TenantID))
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("exact known native precondition did not permit its selected transition", err)
			}
			if commit {
				err = tx.Commit(ctx)
			} else {
				err = tx.Rollback(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			after := snapshotSCIMTerminalPreparationStorage(t, ctx, pool, target.raw)
			if !commit {
				assertSCIMTerminalPreparationStorageUnchanged(t, before, after)
			} else if after.protected != before.protected || after.ciphertext != nil || !bytes.Equal(after.erasedBy, selected) {
				t.Fatal("committed erasure changed more than the selected ciphertext and exact marker")
			}
			assertSCIMTerminalPreparationOriginalReceipt(t, ctx, pool, target)
		})
	}
}

type scimTerminalPreparationStorageOriginal struct {
	raw     []byte
	binding identity.CommandBinding
	receipt []byte
}

func seedSCIMTerminalPreparationStorage(t *testing.T, ctx context.Context, pool *database.Pool, namespace string,
	id byte, state, class string, code FeatureFailureCode, known bool,
) scimTerminalPreparationStorageOriginal {
	t.Helper()
	raw := append(make([]byte, 15), id)
	command := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	registration := standaloneSCIMPatchRegistration()
	operation := registration.Operation
	binding := identity.CommandBinding{
		CommandID: command, TenantID: "tenant-a", UserID: "owner", ActorID: "scim-actor", ActorKind: authorization.SubjectServiceAccount,
		OperationID: operation.OperationID, PolicyID: "scope-policy", PolicyVersion: 7,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, CorrelationID: string(command), RecordID: "original-target",
	}
	claim := commandSafeFields(binding, &operation)
	var receipt, storedClass, resultVersion, terminalAt any
	var wire []byte
	if state == "aborted" {
		var err error
		wire, err = encodeJournalResultFailure(claimRequest{safeFields: claim, feature: &operation},
			featureOutcome(binding, &operation, identity.CommitOutcomeNotCommitted, 0), code, class)
		if err != nil {
			t.Fatal("encode the original native terminal receipt", err)
		}
		receipt, storedClass, resultVersion, terminalAt = wire, class, 1, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,decode(repeat('02',32),'hex'),1,$4) RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,$5,1,1,command_id,'2026-01-02 03:05:05+00',
 '2026-01-02 03:04:05+00','2026-01-02 03:04:05+00','2026-01-02 03:04:05+00',
 convert_to('storage-only-plan-custody','UTF8'),$6,$7,$8,$9::timestamptz FROM claimed`,
		raw, string(binding.TenantID), binding.OperationID, claim, state, resultVersion, storedClass, receipt, terminalAt); err != nil {
		t.Fatal("retain the original scoped claim and journal", err)
	}
	scope := RequestKeyScope{TenantID: binding.TenantID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, Method: "PATCH", RouteID: binding.OperationID}
	fingerprint, safe, err := requestIntentFingerprint(scope, []identity.FeatureField{
		{Name: "target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: binding.RecordID}},
	}, binding.PolicyVersion, [32]byte{3})
	if err != nil {
		t.Fatal(err)
	}
	preparation := requestPreparationIdentity(registration)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,
 key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext,
 scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,scim_preparation_profile,scim_preparation_policy_version)
 VALUES($1,$2,$3,'service-account','PATCH',$4,decode(repeat('00',16),'hex')||$5,$5,$6,1,$7,$8,convert_to('retained-preparation-ciphertext','UTF8'),
 CASE WHEN $9 THEN 'AAAAAAAAAAAAAAAAAAAAAg' END,CASE WHEN $9 THEN 'provider' END,
 CASE WHEN $9 THEN 'AAAAAAAAAAAAAAAAAAAAAQ' END,CASE WHEN $9 THEN decode(repeat('09',32),'hex') END,
 CASE WHEN $9 THEN 7 END)`, namespace, string(binding.TenantID), string(binding.ActorID), binding.OperationID,
		raw, fingerprint[:], safe, preparation[:], known); err != nil {
		t.Fatal("retain the known or legacy original preparation mapping", err)
	}
	return scimTerminalPreparationStorageOriginal{raw: raw, binding: binding, receipt: wire}
}

func seedSCIMTerminalPreparationDisposal(t *testing.T, ctx context.Context, pool *database.Pool, id byte, tenant string) []byte {
	t.Helper()
	raw := append(make([]byte, 15), id)
	if _, err := pool.Raw().Exec(ctx, `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,decode(repeat('04',32),'hex'),1,decode('05','hex')) RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at)
 SELECT command_id,tenant_id,purpose,'pending',1,1,command_id,now()+interval '30 seconds',now(),now(),now() FROM claimed`,
		raw, tenant, scimStandalonePreparationDispositionOperationID); err != nil {
		t.Fatal("retain the selected pending disposal journal scope", err)
	}
	return raw
}

type scimTerminalPreparationStorageSnapshot struct {
	protected            string
	ciphertext, erasedBy []byte
}

func snapshotSCIMTerminalPreparationStorage(t *testing.T, ctx context.Context, pool *database.Pool, target []byte) scimTerminalPreparationStorageSnapshot {
	t.Helper()
	var snapshot scimTerminalPreparationStorageSnapshot
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'claims',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.command_id) FROM identity.identity_command_id_claims k),
 'journals',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j),
 'namespaces',(SELECT jsonb_agg(to_jsonb(n) ORDER BY n.namespace) FROM identity.request_key_namespaces n),
 'mappings',(SELECT jsonb_agg(CASE WHEN m.command_id=$1 THEN to_jsonb(m)-'request_preparation_ciphertext'-'request_preparation_erased_by'
 ELSE to_jsonb(m) END ORDER BY m.command_id) FROM identity.request_key_mappings m))::text,
 r.request_preparation_ciphertext,r.request_preparation_erased_by
 FROM identity.request_key_mappings r WHERE r.command_id=$1`, target).Scan(&snapshot.protected, &snapshot.ciphertext, &snapshot.erasedBy); err != nil {
		t.Fatal("read exact original and neighboring custody", err)
	}
	return snapshot
}

func assertSCIMTerminalPreparationStorageUnchanged(t *testing.T, before, after scimTerminalPreparationStorageSnapshot) {
	t.Helper()
	if after.protected != before.protected || !bytes.Equal(after.ciphertext, before.ciphertext) || !bytes.Equal(after.erasedBy, before.erasedBy) {
		t.Fatal("refusal, migration installation or rollback changed retained custody")
	}
}

func requireSCIMTerminalPreparationStorageRefusal(t *testing.T, err error) {
	t.Helper()
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "23514" {
		t.Fatal("preparation transition did not refuse at its storage guard", err)
	}
}

func assertSCIMTerminalPreparationOriginalReceipt(t *testing.T, ctx context.Context, pool *database.Pool, original scimTerminalPreparationStorageOriginal) {
	t.Helper()
	var observed commandObservation
	if err := observed.scan(pool.Raw().QueryRow(ctx, retainedCommandObservationSQL, original.raw).Scan); err != nil {
		t.Fatal("read the retained original outcome independently of preparation custody", err)
	}
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || operation == nil || binding != original.binding || observed.retired ||
		observed.state == nil || *observed.state != "aborted" || observed.class == nil || *observed.class != "conflict" ||
		observed.resultVersion == nil || *observed.resultVersion != 1 || !bytes.Equal(observed.result, original.receipt) {
		t.Fatal("original terminal scope or exact retained result changed", err)
	}
	// This is canonical native outcome decoding, not QueryCommand authorization
	// or recovery execution. It deliberately does not confer meaning on the
	// storage-only plan sentinel or disclose the retired preparation.
	result, code, err := decodeJournalResultFailure(claimRequest{safeFields: observed.scope, feature: operation}, observed.result, *observed.class)
	if err != nil || result.Binding != original.binding || result.Outcome != identity.CommitOutcomeNotCommitted ||
		result.Feature == nil || result.Feature.Operation != *operation || code != FeatureFailurePrecondition {
		t.Fatal("canonical original precondition result was lost after rollback or erasure", err)
	}
	var failure TypedFeatureFailureError
	if !errors.As(featureFailureError(code), &failure) || failure.Code != FeatureFailurePrecondition {
		t.Fatal("original typed terminal failure no longer reconstructs")
	}
}
