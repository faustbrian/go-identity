//go:build integration

package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeQueuedMagicLinkPayloadQueryAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal("install native delivery state", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	seedQueuedPayloadPlanCorpus(t, ctx, conn.Conn())
	targets := []struct {
		name, state, deployment, purpose string
		want                             bool
	}{
		{"planned", "planned", "test", "identity.magic-link.request", true},
		{"retry-wait", "retry-wait", "test", "identity.magic-link.request", true},
		{"submitted", "submitted", "test", "identity.magic-link.request", false},
		{"uncertain", "outcome-unknown", "test", "identity.magic-link.request", false},
		{"retired", "cancelled", "test", "identity.magic-link.request", false},
		{"another-deployment", "planned", "other", "identity.magic-link.request", false},
		{"unrelated-purpose", "planned", "test", "identity.password.reset-request", false},
		{"wrong-tenant", "planned", "test", "identity.magic-link.request", false},
		{"wrong-command", "planned", "test", "identity.magic-link.request", false},
		{"wrong-effect", "planned", "test", "identity.magic-link.request", false},
		{"absent", "", "test", "identity.magic-link.request", false},
	}
	commands := make([][]byte, len(targets))
	for i, target := range targets {
		command := make([]byte, 16)
		command[0], command[15] = 38, byte(i+1)
		commands[i] = command
		if target.state == "" {
			continue
		}
		original := identity.CommandBinding{TenantID: "tenant-dense", CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
		effect := deliveryEffectID(target.deployment, original, 0)
		if _, err := conn.Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-dense',$2,sha256($1),1,decode('a0','hex')) RETURNING *
 ), original AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM claim RETURNING *
 ) INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,payload_erased_at,state,expires_at)
 SELECT $3,tenant_id,$4,purpose,command_id,0,purpose,'synthetic-magic-flow','magic-link',1,'test-provider',1,1,
 sha256(command_id),1,false,decode('a0','hex'),CASE WHEN $5<>'cancelled' THEN 'magic-plan-envelope' END,
 CASE WHEN $5<>'cancelled' THEN decode(repeat('01',384),'hex') END,
 CASE WHEN $5='cancelled' THEN clock_timestamp() END,$5,'2099-01-01T00:00:00Z' FROM original`,
			command, target.purpose, target.deployment, effect, target.state); err != nil {
			t.Fatal("populate exact retained magic-link effect and command", err)
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.delivery_intents`); err != nil {
		t.Fatal("analyze native delivery relation", err)
	}
	var engine, columns, indexes string
	var total, dense int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||udt_name,E'\n' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name='delivery_intents'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename='delivery_intents'),count(*),count(*) FILTER(WHERE tenant_id='tenant-dense')
 FROM identity.delivery_intents`).Scan(&engine, &columns, &indexes, &total, &dense); err != nil || total != 10430 || dense != 10170 {
		t.Fatal("native magic-link payload corpus distribution changed", total, dense, err)
	}
	t.Logf("engine=%s; effects=%d dense-tenant=%d; columns:\n%s\nindexes:\n%s", engine, total, dense, columns, indexes)
	t.Log("New query, no predecessor: each inspected origin adds one exact delivery-row locking lookup; an invocation inspects at most 16 origins. Native delivery migrations and the existing 10,420-row skew corpus, unforced planner, one reserved connection and no concurrent writers. Synthetic one-byte AAD and 384-byte ciphertext model storage only, not authenticated payload restoration. One discarded warmup and three warm client samples include native transfer/decoding, excluding binding, transaction setup, EXPLAIN and rollback. Every locking sample rolls back. Complete cleaner/admission latency, cold caches, contention, commit cost and production throughput remain unmeasured.")
	for i, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			command := commands[i]
			original := identity.CommandBinding{TenantID: "tenant-dense", CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
			effect := deliveryEffectID("test", original, 0)
			args := []any{"test", "tenant-dense", effect, command}
			switch target.name {
			case "wrong-tenant":
				args[1] = "tenant-other"
			case "wrong-command":
				args[3] = bytes.Repeat([]byte{0xff}, 16)
			case "wrong-effect":
				args[2] = strings.Repeat("f", 64)
			}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), queuedMagicLinkPayloadCandidateSQL, args)
			if !slices.Equal(description.ParamOIDs, []uint32{25, 25, 25, 17}) {
				t.Fatal("magic-link point lookup lost native text/text/text/bytea bindings", description.ParamOIDs)
			}
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx,
					queuedMagicLinkPayloadCandidateSQL, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
				count := 0
				for rows.Next() {
					var aad, ciphertext []byte
					var key string
					if err := rows.Scan(&aad, &key, &ciphertext); err != nil {
						rows.Close()
						t.Fatal("decode native magic-link payload projection", err)
					}
					if !target.want || count != 0 || !bytes.Equal(aad, []byte{0xa0}) || key != "magic-plan-envelope" || !bytes.Equal(ciphertext, bytes.Repeat([]byte{1}, 384)) {
						rows.Close()
						t.Fatal("magic-link lookup crossed original command, deployment, purpose or queued custody")
					}
					count++
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				wantRows := 0
				if target.want {
					wantRows = 1
				}
				if queryErr != nil || count != wantRows {
					t.Fatal("magic-link point lookup changed exact candidate cardinality", count, wantRows, queryErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, queuedMagicLinkPayloadCandidateSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			returned := 0.0
			if target.want {
				returned = 1
			}
			assertQueuedMagicLinkPayloadPointPlan(t, plan, wire, returned)
			t.Logf("warm payload-point client samples=%v; instrumented server=%gms; plan=%s", samples, plan.ExecutionTime, wire)
		})
	}
}

func assertQueuedMagicLinkPayloadPointPlan(t *testing.T, plan deliveryAccountAdmissionPlan, wire []byte, returned float64) {
	t.Helper()
	seek, lock := false, false
	var visit func(deliveryAccountAdmissionPlanNode)
	visit = func(node deliveryAccountAdmissionPlanNode) {
		if node.NodeType == "LockRows" {
			lock = true
		}
		if strings.Contains(node.NodeType, "Scan") {
			condition := node.IndexCond
			scoped := strings.Contains(condition, "deployment") && strings.Contains(condition, "tenant_id")
			point := strings.Contains(condition, "effect_id") || strings.Contains(condition, "command_id") && strings.Contains(condition, "effect_index")
			if node.IndexName == "" || !scoped || !point || node.ActualLoops > 1 ||
				node.ActualRows+node.RowsRemovedByFilter+node.RowsRemovedByIndexRecheck > 1 {
				t.Fatalf("magic-link payload lookup lost its exact native delivery seek: %s", wire)
			}
			seek = true
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	if !seek || !lock || plan.Plan.ActualRows != returned || plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 24 {
		t.Fatalf("magic-link payload lookup is not one bounded locking point seek: %s", wire)
	}
}

func TestUserAnonymizeQueuedMagicLinkOriginsQueryAtScale(t *testing.T) {
	ctx, pool := emptyIntentDatabase(t)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	// This planner-only fixture copies queried column types and the exact optional
	// index from go-capability/postgres/identity at 11ffb8ed753c2fa8e6a6348858e451535f156e41.
	// Importing that Identity adapter here would cycle through delivery/postgres.
	// The native composition test separately installs its genuine migrations.
	if _, err := conn.Exec(ctx, `CREATE TABLE public.capability_identity_one_use(
 tenant_id text COLLATE "C" NOT NULL,purpose text COLLATE "C" NOT NULL,replay_key_version bigint NOT NULL,
 replay_digest bytea NOT NULL,capability_id text COLLATE "C" NOT NULL,proof_fingerprint bytea NOT NULL,
 expires_at timestamptz NOT NULL,max_uses integer NOT NULL,state text COLLATE "C" NOT NULL,
 origin_command_id text COLLATE "C",origin_fingerprint bytea,origin_generation numeric,subject_id text COLLATE "C",
 PRIMARY KEY(tenant_id,purpose,replay_key_version,replay_digest),UNIQUE(tenant_id,purpose,capability_id));
 INSERT INTO public.capability_identity_one_use
 SELECT CASE WHEN n<=18000 THEN 'tenant-dense' WHEN n<=19000 THEN 'tenant-other' ELSE 'tenant-sparse' END,
 CASE WHEN n%11=0 THEN 'identity.password.reset-complete' ELSE 'identity.magic-link.consume' END,
 4294967295,digest,'magic-capability-'||n,digest,'2099-01-01T00:00:00Z',1,
 (ARRAY['issued','reserved','finalized','released','expired','revoked'])[1+n%6],
 CASE WHEN n%17<>0 THEN translate(rtrim(encode(substring(digest FROM 1 FOR 16),'base64'),'='),'+/','-_') END,
 digest,18446744073709551615,
 CASE WHEN n%13=0 THEN NULL WHEN n<=4096 OR n BETWEEN 18001 AND 19000 THEN 'dense'
 WHEN n BETWEEN 19001 AND 19003 THEN 'sparse' ELSE 'neighbor-'||n END
 FROM (SELECT n,sha256(convert_to('magic-origin-plan:'||n,'UTF8')) AS digest FROM generate_series(1,20000) n) corpus`); err != nil {
		t.Fatal("populate typed synthetic Capability planner fixture", err)
	}
	if _, err := conn.Exec(ctx, `CREATE INDEX CONCURRENTLY capability_magic_link_delivery_origins
 ON public.capability_identity_one_use(tenant_id, subject_id, origin_command_id)
 WHERE purpose='identity.magic-link.consume'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;`); err != nil {
		t.Fatal("install exact published optional magic-link origin index", err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE public.capability_identity_one_use`); err != nil {
		t.Fatal("analyze synthetic Capability origins", err)
	}
	var engine, columns, indexes string
	var total, dense, qualifying int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||udt_name||COALESCE(' COLLATE '||collation_name,''),E'\n' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='public' AND table_name='capability_identity_one_use'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='public' AND tablename='capability_identity_one_use'),count(*),count(*) FILTER(WHERE tenant_id='tenant-dense'),
 count(*) FILTER(WHERE purpose='identity.magic-link.consume' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL)
 FROM public.capability_identity_one_use`).Scan(&engine, &columns, &indexes, &total, &dense, &qualifying); err != nil || total != 20000 || dense != 18000 {
		t.Fatal("synthetic Capability corpus distribution changed", total, dense, qualifying, err)
	}
	t.Logf("engine=%s; grants=%d dense-tenant=%d optional-index-entries=%d; columns:\n%s\nindexes:\n%s", engine, total, dense, qualifying, columns, indexes)
	t.Log("New query, no predecessor: one ordered limit+1 origin read per window, then at most 16 exact payload reads. Synthetic planner-only table retains native C-collated text, bytea, numeric, bigint, integer and timestamptz types, primary/unique keys and the exact published partial-index definition; it omits Capability checks, unrelated columns/indexes and genuine issuance/consumption. Companion native composition coverage owns actual migrations and lifecycle correctness. Dense/sparse/absent tenants and accounts, terminal states, other purposes, legacy missing origins and prospective missing subjects are retained. Unforced planner, analyzed 20k-row corpus, one connection, no concurrent writers, one discarded warmup and three warm client samples including transfer/decoding but excluding binding, transaction setup, EXPLAIN and rollback. Cold caches, contention, full cleaner latency and production throughput remain unmeasured.")
	wantOrigins := func(tenant, account string) []string {
		var want []string
		for n := 1; n <= 20000; n++ {
			rowTenant, subject := "tenant-dense", fmt.Sprintf("neighbor-%d", n)
			if n > 19000 {
				rowTenant = "tenant-sparse"
			} else if n > 18000 {
				rowTenant = "tenant-other"
			}
			if n <= 4096 || n > 18000 && n <= 19000 {
				subject = "dense"
			} else if n >= 19001 && n <= 19003 {
				subject = "sparse"
			}
			if rowTenant == tenant && subject == account && n%11 != 0 && n%13 != 0 && n%17 != 0 {
				digest := sha256.Sum256([]byte(fmt.Sprintf("magic-origin-plan:%d", n)))
				want = append(want, base64.RawURLEncoding.EncodeToString(digest[:16]))
			}
		}
		slices.Sort(want)
		return want
	}
	denseOrigins := wantOrigins("tenant-dense", "dense")
	for _, target := range []struct {
		name, tenant, account, after string
		fetch                        int32
	}{
		{"dense-limit-plus-one", "tenant-dense", "dense", "", 17},
		{"dense-single-row", "tenant-dense", "dense", "", 1},
		{"dense-continuation", "tenant-dense", "dense", denseOrigins[len(denseOrigins)/2], 17},
		{"dense-exhausted", "tenant-dense", "dense", denseOrigins[len(denseOrigins)-1], 17},
		{"sparse", "tenant-sparse", "sparse", "", 17},
		{"other-tenant-same-account", "tenant-other", "dense", "", 17},
		{"absent-account", "tenant-dense", "absent", "", 17},
		{"absent-tenant", "tenant-absent", "dense", "", 17},
	} {
		t.Run(target.name, func(t *testing.T) {
			var want []string
			for _, command := range wantOrigins(target.tenant, target.account) {
				if command > target.after && len(want) < int(target.fetch) {
					want = append(want, command)
				}
			}
			args := []any{target.tenant, target.account, target.after, target.fetch}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), queuedMagicLinkOriginsSQL, args)
			if !slices.Equal(description.ParamOIDs, []uint32{25, 25, 25, 20}) && !slices.Equal(description.ParamOIDs, []uint32{25, 25, 25, 23}) {
				t.Fatal("magic-link origins lost native text cursor bindings and integer limit", description.ParamOIDs)
			}
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx,
					queuedMagicLinkOriginsSQL, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
				var got []string
				for rows.Next() {
					var command, generation, capability string
					var fingerprint, replay, proof []byte
					var replayKey int64
					var maxUses int32
					var expires time.Time
					if err := rows.Scan(&command, &fingerprint, &generation, &capability, &replay, &replayKey, &proof, &expires, &maxUses); err != nil {
						rows.Close()
						t.Fatal("decode native Capability origin projection", err)
					}
					if len(got) >= len(want) || command != want[len(got)] || generation != "18446744073709551615" ||
						replayKey != 4294967295 || maxUses != 1 || len(fingerprint) != 32 || !bytes.Equal(fingerprint, replay) ||
						!bytes.Equal(fingerprint, proof) || !strings.HasPrefix(capability, "magic-capability-") ||
						!expires.Equal(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)) {
						rows.Close()
						t.Fatal("origin lookup crossed scope/cursor or lost native grant projection")
					}
					got = append(got, command)
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				if queryErr != nil || !slices.Equal(got, want) {
					t.Fatal("native origins changed exact ordered page", got, want, queryErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, queuedMagicLinkOriginsSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			assertQueuedMagicLinkOriginPagePlan(t, plan, wire, float64(len(want)))
			t.Logf("warm native origin-page client samples=%v; instrumented server=%gms; plan=%s", samples, plan.ExecutionTime, wire)
		})
	}
}

func assertQueuedMagicLinkOriginPagePlan(t *testing.T, plan deliveryAccountAdmissionPlan, wire []byte, returned float64) {
	t.Helper()
	found := false
	var visit func(deliveryAccountAdmissionPlanNode)
	visit = func(node deliveryAccountAdmissionPlanNode) {
		if node.NodeType == "Sort" || strings.Contains(node.NodeType, "Seq Scan") || node.ActualLoops > 1 {
			t.Fatalf("magic-link origin page scanned, sorted or repeated a retained partition: %s", wire)
		}
		if node.IndexName == "capability_magic_link_delivery_origins" {
			found = true
			for _, key := range []string{"tenant_id", "subject_id", "origin_command_id"} {
				if !strings.Contains(node.IndexCond, key) {
					t.Fatalf("magic-link origin page lost native %s qualification: %s", key, wire)
				}
			}
			if node.ActualRows != returned || node.RowsRemovedByFilter+node.RowsRemovedByIndexRecheck != 0 {
				t.Fatalf("magic-link origin LIMIT bounded output but not examined origins: %s", wire)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	if !found || plan.Plan.ActualRows != returned || plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 8*returned+64 {
		t.Fatalf("magic-link origin page exceeded its ordered partial-index seek: %s", wire)
	}
}
