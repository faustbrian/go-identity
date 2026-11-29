//go:build integration

package postgres

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestSSOProviderDeletionRevocationReceipts(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "session_store"
	single := RevokeOneMigrationSource{
		Base: RevocationMigrationSource{Base: MigrationSource{Schema: schema, Version: 20}, Version: 21}, Version: 80,
	}
	one, err := single.Load(ctx)
	if err != nil || len(one) != 3 {
		t.Fatal("load the session-owner revocation history", err)
	}
	apply := func(steps []migrations.Migration) {
		t.Helper()
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("apply native revocation history", err)
			}
		}
	}
	apply(one[2:])
	steps, err := (SSOProviderDeletionSessionRevocationMigrationSource{Schema: schema, Version: 81, ValidationVersion: 82,
		PreviousConstraint: "session_revocations_purpose_check"}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	apply(steps)
	const tenant = "guest-tenant"
	const purpose = "identity.sso.provider-deletion.session-revoke"
	first, firstRaw := providerDeletionIssuanceBatchID(1)
	second, secondRaw := providerDeletionIssuanceBatchID(2)
	wrongPurpose, wrongPurposeRaw := providerDeletionIssuanceBatchID(3)
	wrongTenant, wrongTenantRaw := providerDeletionIssuanceBatchID(4)
	unknown, _ := providerDeletionIssuanceBatchID(5)
	for _, row := range []struct {
		command                 []byte
		tenant, purpose, target string
	}{
		{firstRaw, tenant, purpose, "retained-first"},
		{secondRaw, tenant, purpose, "retained-second"},
		{wrongPurposeRaw, tenant, "identity.session.revoke-one", "ordinary-revocation"},
		{wrongTenantRaw, "different-tenant", purpose, "foreign-revocation"},
	} {
		if _, err := pool.Raw().Exec(ctx, `WITH retained_claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,sha256($1),1,decode('01','hex')) RETURNING command_id,tenant_id,purpose
), retained_command AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT * FROM retained_claim RETURNING command_id,tenant_id,purpose
)
 INSERT INTO session_store.session_revocations
 (command_id,tenant_id,purpose,user_id,session_id,before_version,after_version,binding_digest,record_digest)
 SELECT command_id,tenant_id,purpose,'former-session-owner',$4,2,3,sha256($1),sha256($1) FROM retained_command`,
			row.command, row.tenant, row.purpose, row.target); err != nil {
			t.Fatal("insert the retained journal receipt without any live payload", err)
		}
	}
	repo, err := NewRepository(pool, Config{Schema: schema, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Get(ctx, tenant, "retained-first"); !errors.Is(err, ErrRecordAbsent) {
		t.Fatal("test must have no live session payload", err)
	}
	got, err := repo.ObserveSSOProviderDeletionRevocations(ctx, tenant, []identity.CommandID{second, wrongTenant, unknown, first, wrongPurpose})
	want := []SSOProviderDeletionRevocationReceipt{{RevocationCommandID: second, SessionID: "retained-second"}, {RevocationCommandID: first, SessionID: "retained-first"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("read only exact positive same-tenant provider revocations in input order", err)
	}
	if got, err := repo.ObserveSSOProviderDeletionRevocations(ctx, tenant, nil); err != nil || got != nil {
		t.Fatal("empty lookup is a no-op", err)
	}
	for _, invalid := range [][]identity.CommandID{{first, first}, {"invalid"}, make([]identity.CommandID, 65)} {
		if got, err := repo.ObserveSSOProviderDeletionRevocations(ctx, tenant, invalid); !errors.Is(err, session.ErrInvalidSessionCommand) || got != nil {
			t.Fatal("reject duplicate, malformed, and oversized inputs without partial output", err)
		}
	}

	t.Run("maximum-batch-uses-the-retained-journal-index", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `WITH corpus AS (
 SELECT CASE WHEN n<=19900 THEN 'guest-tenant' ELSE 'sparse-tenant' END AS tenant_id,
 substring(sha256(convert_to('revocation-probe-'||n,'UTF8')) FROM 1 FOR 16) AS command_id,'probe-session-'||n AS session_id
 FROM generate_series(1,20000) n
), claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,'identity.sso.provider-deletion.session-revoke',sha256(command_id),1,decode('01','hex') FROM corpus
 RETURNING command_id,tenant_id,purpose
), owned AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT * FROM claimed RETURNING command_id,tenant_id,purpose
)
 INSERT INTO session_store.session_revocations
 (command_id,tenant_id,purpose,user_id,session_id,before_version,after_version,binding_digest,record_digest)
 SELECT o.command_id,o.tenant_id,o.purpose,'former-session-owner',c.session_id,2,3,sha256(o.command_id),sha256(o.command_id)
 FROM owned o JOIN corpus c USING(command_id);
 ANALYZE session_store.session_revocations`); err != nil {
			t.Fatal("populate the native retained journal and command links", err)
		}
		statement := providerDeletionRevocationBatchSelect(repo.schema)
		conn, err := pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		description, err := conn.Conn().PgConn().Prepare(ctx, "cache_target_binding_probe", statement, nil)
		conn.Release()
		if err != nil || !reflect.DeepEqual(description.ParamOIDs, []uint32{pgtype.TextOID, pgtype.ByteaArrayOID, pgtype.TextOID}) {
			t.Fatal("measure the real pgx text, bytea array and text bindings", err)
		}
		var engine string
		if err := pool.Raw().QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
			t.Fatal(err)
		}
		t.Logf("engine=%s; 19900 dense and 100 sparse additional native rows; real SQL=%s; parameter OIDs=%v; client includes pool and decoding, isolated warm data", engine, statement, description.ParamOIDs)
		for _, sample := range []struct {
			name, tenant string
			upper        int
			found        bool
		}{
			{"dense-hit", tenant, 16000, true}, {"sparse-hit", "sparse-tenant", 20000, true},
			{"dense-no-match", tenant, 20100, false},
		} {
			t.Run(sample.name, func(t *testing.T) {
				ids, raw := make([]identity.CommandID, 64), make([][]byte, 64)
				var want []SSOProviderDeletionRevocationReceipt
				for i := range ids {
					ordinal := sample.upper - i
					digest := sha256.Sum256(fmt.Appendf(nil, "revocation-probe-%d", ordinal))
					raw[i] = digest[:16]
					ids[i] = identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[i]))
					if sample.found {
						want = append(want, SSOProviderDeletionRevocationReceipt{RevocationCommandID: ids[i], SessionID: fmt.Sprintf("probe-session-%d", ordinal)})
					}
				}
				elapsed := make([]time.Duration, 0, 3)
				for n := range 4 {
					started := time.Now()
					got, err := repo.ObserveSSOProviderDeletionRevocations(ctx, identity.TenantID(sample.tenant), ids)
					took := time.Since(started)
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Fatal("maximum reverse-order batch lost native revocation targets", err)
					}
					if n != 0 {
						elapsed = append(elapsed, took)
					}
				}
				var plan []byte
				if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+statement,
					sample.tenant, raw, purpose).Scan(&plan); err != nil {
					t.Fatal("measure primary's actual native batch statement", err)
				}
				var explained []struct{ Plan adminRevokePairQueryPlan }
				if err := json.Unmarshal(plan, &explained); err != nil || len(explained) != 1 || explained[0].Plan.ActualRows != float64(len(want)) ||
					explained[0].Plan.SharedHitBlocks+explained[0].Plan.SharedReadBlocks > 1024 {
					t.Fatal("batch did not retain bounded execution on 20000 journal rows", err)
				}
				var exact bool
				var inspect func(adminRevokePairQueryPlan)
				inspect = func(node adminRevokePairQueryPlan) {
					if node.Relation == "session_revocations" {
						exact = node.Index == "session_revocations_pkey" && strings.Contains(node.IndexCondition, "tenant_id") &&
							strings.Contains(node.IndexCondition, "command_id") && node.ActualLoops <= 64 && node.ActualRows+node.RemovedFilter <= 1
					}
					for _, child := range node.Plans {
						inspect(child)
					}
				}
				inspect(explained[0].Plan)
				if !exact {
					t.Fatal("batch did not use at most 64 exact tenant-and-command journal probes")
				}
				t.Logf("max native batch, three warm client executions: %v; analyzed statement only: %s", elapsed, plan)
			})
		}
	})
}
