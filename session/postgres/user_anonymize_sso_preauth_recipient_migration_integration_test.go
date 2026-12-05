//go:build integration

package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeSSOPreAuthRecipientMigrationNativeProjectionAndBoundedPlan(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: 2 * time.Second}
	applyTransactional := func(source migrations.Source) {
		t.Helper()
		steps, err := source.Load(ctx)
		if err != nil || len(steps) != 1 {
			t.Fatal("load canonical transactional migration")
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin canonical migration")
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, steps[0].UpSQL()); err != nil {
			t.Fatal("apply canonical transactional migration")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit canonical migration")
		}
	}
	applyTransactional(PreAuthMigrationSource{Schema: c.Schema, Version: 25})
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("sample disposable database clock")
	}
	now = now.UTC().Add(-time.Second)

	// These original browser records use actual native insertion and one-use
	// transitions. No recovery-session table or row is needed to discover them.
	insertRecovery := func(tenant identity.TenantID, recipient identity.UserID, consumed bool) string {
		t.Helper()
		record, use, cookie, key := ssoRecoveryConsumeFixture(t, now)
		spec, err := record.SSORecoveryBindings()
		if err != nil {
			t.Fatal("project original recovery fixture")
		}
		spec.Transaction.Binding.ID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal("allocate original browser flow")
		}
		spec.Transaction.Binding.Intent.TenantID, spec.Scope.RecipientID = tenant, recipient
		spec.Transaction.Cookie, err = cookie.SSORecoveryPreAuthDigest(key, spec.Transaction.Binding, spec.Scope)
		if err != nil {
			t.Fatal("bind original cookie to recipient and tenant")
		}
		record, err = session.NewSSORecoveryPreAuthTransaction(spec)
		if err != nil {
			t.Fatal("construct original scoped browser record")
		}
		use.Command.TenantID, use.Command.UserID = tenant, recipient
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin original browser fixture")
		}
		defer tx.Rollback(ctx)
		q := preAuthTestTx{tx}
		if err := insertPreAuthProfile(ctx, q, c, record, session.PreAuthProviderBinding{}, true); err != nil {
			t.Fatal("insert original schema-3 browser record")
		}
		if consumed {
			if err := ConsumeSSORecoveryPreAuth(ctx, q, c, record, use, spec.Scope, spec.Transaction.Binding.Intent.Origin, cookie, key); err != nil {
				t.Fatal("retain actual native consumed browser custody")
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit original browser fixture")
		}
		return string(spec.Transaction.Binding.ID)
	}
	issued := insertRecovery("recipient-tenant", "target-recipient", false)
	consumed := insertRecovery("recipient-tenant", "target-recipient", true)
	otherRecipient := insertRecovery("recipient-tenant", "other-recipient", false)
	otherTenant := insertRecovery("other-tenant", "target-recipient", false)
	ordinary := testPreAuth(t, now)
	_, providerRecord, provider := oneTapStorageFixture(t)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin separate ordinary and provider profiles")
	}
	defer tx.Rollback(ctx)
	if err := InsertPreAuth(ctx, preAuthTestTx{tx}, c, ordinary); err != nil {
		t.Fatal("insert ordinary profile")
	}
	if err := insertSelectedPreAuth(ctx, preAuthTestTx{tx}, c, providerRecord, provider); err != nil {
		t.Fatal("insert provider profile")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit separate pre-auth profiles")
	}
	const retainedSnapshotSQL = `SELECT sha256(convert_to(string_agg(to_jsonb(p)::text||ctid::text||xmin::text,'' ORDER BY tenant_id,flow_id),'UTF8')) FROM session_store.preauth_transactions p`
	var before, after []byte
	if err := pool.Raw().QueryRow(ctx, retainedSnapshotSQL).Scan(&before); err != nil {
		t.Fatal("snapshot original private records without disclosure")
	}
	applyTransactional(UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{Schema: c.Schema, Version: 183})
	steps, err := (UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{Schema: c.Schema, Version: 184}).Load(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load concurrent recipient index")
	}
	// CREATE INDEX CONCURRENTLY must run outside an enclosing transaction.
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install concurrent recipient-order index on populated storage")
	}
	if err := pool.Raw().QueryRow(ctx, retainedSnapshotSQL).Scan(&after); err != nil || !bytes.Equal(before, after) {
		t.Fatal("projection or concurrent index rewrote original records or custody")
	}
	var ready bool
	if err := pool.Raw().QueryRow(ctx, `SELECT indisvalid AND indisready AND NOT indisunique
 FROM pg_index WHERE indexrelid='session_store.preauth_transactions_sso_recipient_order'::regclass`).Scan(&ready); err != nil || !ready {
		t.Fatal("concurrent recipient index is not ready and valid")
	}

	candidatesSQL := ssoPreAuthSweepCandidatesSQL("session_store")
	assertCandidates := func(t *testing.T, tenant, recipient string, want []string) {
		t.Helper()
		rows, err := pool.Raw().Query(ctx, candidatesSQL, tenant, recipient, int32(33))
		if err != nil {
			t.Fatal("read exact recipient candidates")
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || !slices.Equal(got, want) {
			t.Fatal("recipient lookup crossed profile, recipient, tenant or stable flow order")
		}
	}
	want := []string{issued, consumed}
	slices.Sort(want)
	var absentRecoveryStorage bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('session_store.sso_recovery_sessions') IS NULL`).Scan(&absentRecoveryStorage); err != nil || !absentRecoveryStorage {
		t.Fatal("browser discovery fixture unexpectedly depends on native recovery sessions")
	}
	assertCandidates(t, "recipient-tenant", "target-recipient", want)
	assertCandidates(t, "recipient-tenant", "other-recipient", []string{otherRecipient})
	assertCandidates(t, "other-tenant", "target-recipient", []string{otherTenant})
	var issuedCount, consumedCount, nonRecoveryCount int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 count(*) FILTER(WHERE tenant_id='recipient-tenant' AND session_store.sso_preauth_recipient_id(record)='target-recipient' AND state='issued'),
 count(*) FILTER(WHERE tenant_id='recipient-tenant' AND session_store.sso_preauth_recipient_id(record)='target-recipient' AND state='consumed'),
 count(*) FILTER(WHERE session_store.sso_preauth_recipient_id(record) IS NULL)
 FROM session_store.preauth_transactions`).Scan(&issuedCount, &consumedCount, &nonRecoveryCount); err != nil || issuedCount != 1 || consumedCount != 1 || nonRecoveryCount != 2 {
		t.Fatal("recipient projection lost terminal browser custody or included ordinary/provider profiles")
	}
	installSSORecoveryStorage(t, ctx, pool)
	nativeSpec := ssoRecoveryStorageFixture(t)
	nativeSpec.TenantID, nativeSpec.RecipientID = "recipient-tenant", "target-recipient"
	nativeSpec = ssoRecoveryStorageCSRF(t, nativeSpec)
	native := ssoRecoveryStorageRecord(t, nativeSpec)
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin separate native recovery session")
	}
	defer tx.Rollback(ctx)
	if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, native); err != nil {
		t.Fatal("insert separate native recovery session")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit separate native recovery session")
	}
	assertCandidates(t, "recipient-tenant", "target-recipient", want)
	retainedNative, err := ReadSSORecoverySession(ctx, pool.Raw(), c, nativeSpec.TenantID, nativeSpec.SessionID)
	if err != nil {
		t.Fatal("recipient lookup changed independent native recovery profile")
	}
	assertSSORecoveryStorageProjection(t, retainedNative, nativeSpec)

	// Canonically encoded synthetic rows match their tenant, recipient and flow
	// projections. Their deterministic non-bearer digests are SQL-plan fixtures,
	// not browser possession, actual issuance authority or production throughput.
	template, err := testSSORecoveryPreAuth(t).SSORecoveryBindings()
	if err != nil {
		t.Fatal("project canonical synthetic template")
	}
	batch := &pgx.Batch{}
	expected := make(map[string][]string)
	const corpusSize = 4608
	for ordinal := 1; ordinal <= corpusSize; ordinal++ {
		spec := template
		tenant, recipient := "plan-tenant", "unrelated"
		if ordinal > 4096 {
			tenant, recipient = "plan-foreign", "dense"
		} else if ordinal >= 4081 && ordinal <= 4083 {
			recipient = "sparse"
		} else if ordinal%8 == 0 {
			recipient = "dense"
		}
		id := fmt.Sprintf("%021dA", ordinal)
		spec.Transaction.Binding.ID = identity.PreAuthTransactionID(id)
		spec.Transaction.Binding.Intent.TenantID, spec.Scope.RecipientID = identity.TenantID(tenant), identity.UserID(recipient)
		spec.Transaction.Cookie.Sum = sha256.Sum256([]byte("synthetic-recipient-plan-" + id))
		record, err := session.NewSSORecoveryPreAuthTransaction(spec)
		if err != nil {
			t.Fatal("construct canonical synthetic browser record")
		}
		payload, err := encodePreAuth(record)
		if err != nil {
			t.Fatal("encode canonical synthetic browser record")
		}
		batch.Queue(`INSERT INTO session_store.preauth_transactions
 (tenant_id,flow_id,record,issued_at,expires_at,digest_version,digest,issued_version,version,state)
 VALUES($1,$2,$3,$4,$5,$6,$7,1,1,'issued')`, tenant, id, payload,
			spec.Transaction.Binding.IssuedAt.Format(storedTimeLayout), spec.Transaction.Binding.ExpiresAt.Format(storedTimeLayout), int64(spec.Transaction.Cookie.KeyVersion), spec.Transaction.Cookie.Sum[:])
		expected[tenant+"/"+recipient] = append(expected[tenant+"/"+recipient], id)
	}
	results := pool.Raw().SendBatch(ctx, batch)
	defer results.Close()
	for range corpusSize {
		if _, err := results.Exec(); err != nil {
			t.Fatal("insert bounded canonical synthetic corpus")
		}
	}
	if err := results.Close(); err != nil {
		t.Fatal("finish synthetic corpus batch")
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.preauth_transactions`); err != nil {
		t.Fatal("analyze representative synthetic recipient distribution")
	}
	t.Log("Unforced PostgreSQL planner; 4608 synthetic canonical records plus six native profile fixtures; dense=512, sparse=3, foreign dense=512. One warmup and two warm serial samples per lookup; no production throughput, cold-cache, concurrency or maintenance claim. Binding values and private records are not logged.")
	for _, test := range []struct {
		name, tenant, recipient string
		limit                   int32
	}{
		{"dense-at-32", "plan-tenant", "dense", 32},
		{"dense-lookahead-33", "plan-tenant", "dense", 33},
		{"sparse-under-cap", "plan-tenant", "sparse", 33},
		{"foreign-same-recipient", "plan-foreign", "dense", 33},
		{"missing-recipient", "plan-tenant", "missing", 33},
		{"missing-tenant", "plan-missing", "dense", 33},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := expected[test.tenant+"/"+test.recipient]
			if len(want) > int(test.limit) {
				want = want[:test.limit]
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal("begin bounded plan sample")
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
				t.Fatal("bound candidate plan execution")
			}
			statement, err := tx.Prepare(ctx, "", candidatesSQL)
			if err != nil {
				t.Fatal("describe exact candidate bindings")
			}
			t.Logf("exact SQL=%s; native binding types=string,string,int32; parameter_oids=%v", candidatesSQL, statement.ParamOIDs)
			args := []any{test.tenant, test.recipient, test.limit}
			for sample := range 3 {
				var encoded []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+candidatesSQL, args...).Scan(&encoded); err != nil {
					t.Fatal("explain exact recipient-order candidate query")
				}
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					PlanningTime  float64 `json:"Planning Time"`
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
					t.Fatal("decode recipient candidate plan")
				}
				root := plans[0].Plan
				assertSSOPreAuthRecipientOrderedPlan(t, root, len(want), int(test.limit))
				if sample > 0 {
					t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g returned=%g shared_hit=%g shared_read=%g", sample, plans[0].PlanningTime, plans[0].ExecutionTime, root.ActualRows*root.ActualLoops, root.SharedHitBlocks, root.SharedReadBlocks)
				}
			}
			rows, err := tx.Query(ctx, candidatesSQL, args...)
			if err != nil {
				t.Fatal("execute exact ordered bounded candidate query")
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || !slices.Equal(got, want) {
				t.Fatal("bounded candidate query changed exact membership or flow order")
			}
		})
	}
}

func assertSSOPreAuthRecipientOrderedPlan(t *testing.T, root adminRevokePairQueryPlan, returned, limit int) {
	t.Helper()
	if root.NodeType != "Limit" || root.ActualRows*root.ActualLoops != float64(returned) || root.SharedHitBlocks+root.SharedReadBlocks > 256 {
		t.Error("candidate query exceeded its result or buffer bound")
	}
	indexed := false
	var visit func(adminRevokePairQueryPlan)
	visit = func(node adminRevokePairQueryPlan) {
		if strings.Contains(node.NodeType, "Sort") || strings.Contains(node.NodeType, "Bitmap") || strings.Contains(node.NodeType, "Seq Scan") {
			t.Error("candidate query scanned or sorted history instead of ordered recipient access")
		}
		if node.Relation == "preauth_transactions" {
			indexed = true
			examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
			if node.Index != "preauth_transactions_sso_recipient_order" || !strings.Contains(node.IndexCondition, "tenant_id") || !strings.Contains(node.IndexCondition, "sso_preauth_recipient_id") || node.ActualRows*node.ActualLoops != float64(returned) || examined > float64(limit) {
				t.Error("candidate query lost named recipient-order index or bounded matching work")
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !indexed {
		t.Error("candidate plan did not access the named recipient-order index")
	}
}
