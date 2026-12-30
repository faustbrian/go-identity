//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type nativeOTPDeliveryOriginScenario struct {
	rollback, suppressed, legacy bool
	discovery                    bool
	plans                        bool
	erasure                      bool
	decoy                        bool
	decoySend                    bool
	mfaLoginSwap                 bool
}

func (s *nativeOTPDeliveryOriginScenario) configure(t *testing.T, ctx context.Context, db *pgx.Conn, config *SendConfig) {
	t.Helper()
	if !s.legacy {
		history, err := (UserAnonymizeDeliveryOriginsMigrationSource{Schema: "otp_store", Version: 104}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	config.Templates[0].Channel = delivery.ChannelSMS
	config.Templates[0].Subject = ""
	if _, err := db.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','phone','phone','+358401234567',true,true,1,2,1,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
}

func (s *nativeOTPDeliveryOriginScenario) run(t *testing.T, ctx context.Context, db *pgx.Conn, service *SendService, request otp.SendRequest) {
	t.Helper()
	request.Channel = otp.ChannelSMS
	destination := "+358401234567"
	if s.suppressed {
		destination = "+358409999999"
	}
	var err error
	request.Destination, err = otp.NewDestinationInput(destination)
	if err != nil {
		t.Fatal(err)
	}
	request.Caller = request.Caller.Clone()
	request.Caller.Request.Subject.Kind = authorization.SubjectServiceAccount
	request.Caller.Request.Subject.ID = "AAAAAAAAAAAAAAAAAAAAAw"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("native-anonymous-sms-origin"))
	if err != nil {
		t.Fatal(err)
	}
	if s.rollback {
		if _, err := db.Exec(ctx, `ALTER TABLE identity.delivery_intents ADD CONSTRAINT native_origin_delivery_reject CHECK(false)`); err != nil {
			t.Fatal(err)
		}
	}
	sendStarted := time.Now()
	result, sendErr := service.Send(ctx, request)
	if s.plans {
		t.Logf("genuine anonymous SMS Send with optional native origin: elapsed=%s outcome=%v error=%T; end-to-end operation, not isolated INSERT timing", time.Since(sendStarted), result.Outcome, sendErr)
	}
	if s.rollback {
		if sendErr == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("delivery rejection did not abort native Send")
		}
	} else if sendErr != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatalf("native anonymous SMS Send did not commit: outcome=%v error=%T", result.Outcome, sendErr)
	}
	var challenges, deliveries int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges),(SELECT count(*) FROM identity.delivery_intents)`).Scan(&challenges, &deliveries); err != nil {
		t.Fatal(err)
	}
	want, wantChallenges := 1, 1
	if s.rollback || s.suppressed {
		want, wantChallenges = 0, 0
	}
	// A suppressed send keeps one never-delivered decoy challenge.
	if s.suppressed {
		wantChallenges = 1
	}
	if challenges != wantChallenges || deliveries != want {
		t.Fatalf("native challenge and delivery split: challenges=%d delivery=%d", challenges, deliveries)
	}
	if s.suppressed && s.decoySend {
		testNativeOTPDecoySend(t, ctx, db, service, request, result.CommandID)
		return
	}
	if s.legacy {
		history, err := (UserAnonymizeDeliveryOriginsMigrationSource{Schema: "otp_store", Version: 104}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
		again, err := service.Send(ctx, request)
		if err != nil || again != result {
			t.Fatal("origin installation changed legacy original replay", err)
		}
		var origins int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&origins); err != nil || origins != 0 {
			t.Fatal("migration or replay classified a legacy original", err)
		}
		return
	}
	var origins, exact int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&origins); err != nil {
		t.Fatal(err)
	}
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins o
 JOIN otp_store.challenges c ON (c.tenant_id,c.challenge_id,c.issue_command_id,c.issue_command_purpose,c.issue_fingerprint)
  =(o.tenant_id,o.challenge_id,o.command_id,o.command_purpose,o.command_fingerprint)
 JOIN identity.commands j ON (j.tenant_id,j.command_id,j.purpose,j.generation)
  =(o.tenant_id,o.command_id,o.command_purpose,o.command_generation)
 JOIN identity.delivery_intents d ON (d.tenant_id,d.command_id,d.command_purpose,d.effect_id,d.effect_index)
  =(o.tenant_id,o.command_id,o.command_purpose,o.effect_id,o.effect_index)
 WHERE o.user_id='AAAAAAAAAAAAAAAAAAAAAg' AND o.command_id=$1 AND j.state='committed'
 AND c.subject_id='' AND d.subject_id<>o.user_id`, command).Scan(&exact); err != nil {
		t.Fatal(err)
	}
	if origins != want || exact != want {
		t.Fatalf("native authenticated recipient origin missing or misbound: origins=%d exact=%d want=%d", origins, exact, want)
	}
	if !s.rollback {
		again, err := service.Send(ctx, request)
		if err != nil || again != result {
			t.Fatal("origin projection changed original replay", err)
		}
		var after int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&after); err != nil || after != origins {
			t.Fatal("replay duplicated origin", err)
		}
	}
	if s.discovery {
		testNativeDeliveryOriginDiscovery(t, ctx, db, service, request, result.CommandID)
	}
	if s.erasure {
		testNativeOTPAnonymizeErasure(t, ctx, db, result.CommandID)
	}
	if s.decoy {
		testNativeOTPDecoyStorage(t, ctx, db, service.pool)
	}
	if s.mfaLoginSwap {
		testNativeDeliveryOriginMFALoginSwap(t, ctx, db, service, request, result)
	}
	if s.plans {
		testNativeDeliveryOriginPlans(t, ctx, db, service, request, command)
	}
}

func TestNativeAnonymousSMSDeliveryOriginCommit(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{})
}

func TestNativeAnonymousSMSDeliveryOriginRollback(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{rollback: true})
}

func TestNativeAnonymousSMSDeliveryOriginSuppression(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{suppressed: true})
}

func TestNativeAnonymousSMSDeliveryOriginLegacy(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{legacy: true})
}

func TestNativeAnonymousSMSDeliveryOriginAdmittedDiscovery(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{discovery: true})
}

// The MFA login widening swaps the command purpose check on a populated
// projection without touching its rows or the original replay.
func TestNativeAnonymousSMSDeliveryOriginMFALoginSwap(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{mfaLoginSwap: true})
}

func TestNativeAnonymousSMSDeliveryOriginQueriesAtScale(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{plans: true})
}

func testNativeDeliveryOriginPlans(t *testing.T, ctx context.Context, db *pgx.Conn, service *SendService, request otp.SendRequest, original []byte) {
	t.Helper()
	// Controlled representative storage population is not a native Send budget.
	// Retain the test's cancellation while avoiding the fixture's 30-second
	// operation deadline for the one isolated 16K-row setup.
	setup, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ctx = setup
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('AAAAAAAAAAAAAAAAAAAAAQ','plan-sibling','active',1)`); err != nil {
		t.Fatal(err)
	}
	// This isolated synthetic corpus exercises real installed column widths, FKs,
	// immutable rows and indexes, not native cryptographic issuance. Its cloned
	// command/challenge bytes must never be treated as authenticated originals.
	if _, err := tx.Exec(ctx, `WITH g AS MATERIALIZED(SELECT n,decode(lpad(to_hex(n),32,'0'),'hex') AS key FROM generate_series(1,16384) n),
 k AS (INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT g.key,k.tenant_id,k.purpose,k.fingerprint,k.fingerprint_key_version,k.safe_fields FROM g CROSS JOIN identity.identity_command_id_claims k WHERE k.command_id=$1 RETURNING command_id),
 j AS (INSERT INTO identity.commands SELECT (jsonb_populate_record(NULL::identity.commands,to_jsonb(j)||jsonb_build_object('command_id',k.command_id))).*
 FROM identity.commands j CROSS JOIN k WHERE j.command_id=$1 RETURNING command_id),
 c AS (INSERT INTO otp_store.challenges SELECT (jsonb_populate_record(NULL::otp_store.challenges,to_jsonb(c)||jsonb_build_object('challenge_id','plan-'||g.n,'issue_command_id',j.command_id,'scope_digest',decode(lpad(to_hex(g.n),64,'0'),'hex')))).*
 FROM otp_store.challenges c CROSS JOIN j JOIN g ON g.key=j.command_id WHERE c.issue_command_id=$1 RETURNING tenant_id,challenge_id,issue_command_id,issue_command_purpose,issue_fingerprint)
 INSERT INTO otp_store.user_anonymize_delivery_origins(tenant_id,user_id,command_id,command_purpose,command_fingerprint,command_generation,challenge_id,effect_id,effect_index)
 SELECT c.tenant_id,CASE WHEN g.n<=8192 THEN 'AAAAAAAAAAAAAAAAAAAAAg' ELSE 'plan-sibling' END,c.issue_command_id,c.issue_command_purpose,c.issue_fingerprint,1,c.challenge_id,md5(g.n::text)||md5(g.n::text),0
 FROM c JOIN g ON g.key=c.issue_command_id`, original); err != nil {
		t.Fatal("populate isolated origin cost corpus", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE otp_store.user_anonymize_delivery_origins; ANALYZE identity.commands`); err != nil {
		t.Fatal(err)
	}
	readiness := `SELECT pg_catalog.to_regclass($1) IS NOT NULL`
	readyStatement, err := tx.Prepare(ctx, "", readiness)
	if err != nil || len(readyStatement.ParamOIDs) != 1 || readyStatement.ParamOIDs[0] != pgtype.TextOID {
		t.Fatal("native readiness text binding", err)
	}
	t.Logf("readiness SQL=%s Go bindings=string prepared OIDs=%v", readiness, readyStatement.ParamOIDs)
	for sample := range 4 {
		started := time.Now()
		var raw []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+readiness, `"otp_store".user_anonymize_delivery_origins`).Scan(&raw); err != nil {
			t.Fatal("measure exact native optional-schema probe", err)
		}
		if sample > 0 {
			t.Logf("readiness sample=%d client=%s plan=%s", sample, time.Since(started), raw)
		}
	}
	// This is the exact native indexed INSERT SELECT, not replacement authority.
	// These genuine retained originals are committed, so the pending predicate
	// must admit zero rows. The successful native write above is measured only
	// within its actual Send; it is not misreported as successful INSERT EXPLAIN.
	insertSQL := `INSERT INTO "otp_store".user_anonymize_delivery_origins
 (tenant_id,user_id,command_id,command_purpose,command_fingerprint,command_generation,challenge_id,effect_id,effect_index)
 SELECT c.tenant_id,$1,c.issue_command_id,c.issue_command_purpose,c.issue_fingerprint,j.generation,c.challenge_id,$2,0
 FROM "otp_store".challenges c
 JOIN identity.commands j ON (j.tenant_id,j.command_id,j.purpose)=(c.tenant_id,c.issue_command_id,c.issue_command_purpose)
 WHERE c.tenant_id=$3 AND c.challenge_id=$4 AND c.issue_command_id=$5 AND c.issue_command_purpose=$6
 AND c.subject_id=$7 AND j.state='pending'`
	insertStatement, err := tx.Prepare(ctx, "", insertSQL)
	if err != nil || len(insertStatement.ParamOIDs) != 7 || insertStatement.ParamOIDs[4] != pgtype.ByteaOID {
		t.Fatal("native incremental INSERT typed bindings", err)
	}
	t.Logf("incremental SQL=%s Go bindings=string,string,string,string,[]byte,string,string prepared OIDs=%v", insertSQL, insertStatement.ParamOIDs)
	selectSQL := insertSQL[strings.Index(insertSQL, " SELECT ")+1:]
	selectStatement, err := tx.Prepare(ctx, "", selectSQL)
	if err != nil || len(selectStatement.ParamOIDs) != 7 || selectStatement.ParamOIDs[4] != pgtype.ByteaOID {
		t.Fatal("native incremental SELECT typed bindings", err)
	}
	t.Logf("incremental SELECT SQL=%s prepared OIDs=%v", selectSQL, selectStatement.ParamOIDs)
	var beforeIncremental int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&beforeIncremental); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct{ name, challenge string }{
		{"genuine-committed-original", base64.RawURLEncoding.EncodeToString(original)},
		{"representative-stored-original", "plan-8192"},
		{"absent-target", "plan-absent"},
	} {
		key := original
		if candidate.name == "representative-stored-original" {
			key = make([]byte, 16)
			binary.BigEndian.PutUint64(key[8:], 8192)
		}
		args := []any{"AAAAAAAAAAAAAAAAAAAAAg", strings.Repeat("a", 64), "AAAAAAAAAAAAAAAAAAAAAQ", candidate.challenge, key, "identity.otp.send", ""}
		for i, arg := range args {
			if _, err := pgtype.NewMap().Encode(insertStatement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
				t.Fatal("native INSERT binding cannot encode", i, err)
			}
		}
		for _, statement := range []struct{ name, sql string }{{"insert", insertSQL}, {"select", selectSQL}} {
			for sample := range 4 {
				started := time.Now()
				var raw []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+statement.sql, args...).Scan(&raw); err != nil {
					t.Fatal("measure exact native terminal/absent exclusion", err)
				}
				var plan []struct {
					Plan struct {
						Rows float64 `json:"Actual Rows"`
					}
				}
				if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 || plan[0].Plan.Rows != 0 {
					t.Fatal("terminal/absent incremental query admitted rows", err)
				}
				if sample > 0 {
					t.Logf("incremental statement=%s case=%s sample=%d admitted_rows=0 client=%s plan=%s", statement.name, candidate.name, sample, time.Since(started), raw)
				}
			}
		}
	}
	var afterIncremental int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&afterIncremental); err != nil || afterIncremental != beforeIncremental {
		t.Fatal("excluded incremental INSERT changed retained origins", err)
	}
	sql := strings.ReplaceAll(readUserAnonymizeDeliveryOriginsSQL, "@schema@", `"otp_store"`)
	prepared, err := tx.Prepare(ctx, "", sql)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.ParamOIDs) != 4 || prepared.ParamOIDs[2] != pgtype.ByteaOID {
		t.Fatal("origin cursor is not native bytea", prepared.ParamOIDs)
	}
	t.Logf("production SQL=%s Go bindings=string,string,[]byte,int32 prepared OIDs=%v", sql, prepared.ParamOIDs)
	key := func(n uint64) []byte { raw := make([]byte, 16); binary.BigEndian.PutUint64(raw[8:], n); return raw }
	for _, c := range []struct {
		name, user string
		after      []byte
		want       int
	}{
		{"dense-first", "AAAAAAAAAAAAAAAAAAAAAg", []byte{}, 17},
		{"dense-tail", "AAAAAAAAAAAAAAAAAAAAAg", key(8190), 3},
		{"sparse-original", "AAAAAAAAAAAAAAAAAAAAAg", key(16384), 1},
		{"sibling", "plan-sibling", key(16380), 4},
		{"missing-user", "absent", []byte{}, 0},
	} {
		args := []any{"AAAAAAAAAAAAAAAAAAAAAQ", c.user, c.after, int32(17)}
		for i, arg := range args {
			if _, err := pgtype.NewMap().Encode(prepared.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
				t.Fatal("native binding cannot encode", i, err)
			}
		}
		for sample := range 4 {
			started := time.Now()
			var raw []byte
			if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct {
				Plan struct {
					Rows float64 `json:"Actual Rows"`
				}
				Execution float64 `json:"Execution Time"`
			}
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Rows != float64(c.want) {
				t.Fatal("origin cost corpus returned wrong rows", err, string(raw))
			}
			if !strings.Contains(string(raw), "otp_delivery_origins_user") {
				t.Fatal("normal planner did not use exact user seek", string(raw))
			}
			if sample > 0 {
				t.Logf("case=%s sample=%d rows=%d server_ms=%g client=%s plan=%s", c.name, sample, c.want, plans[0].Execution, time.Since(started), raw)
			}
		}
	}
	// Native Send borrows other connections. Publish only this disposable test
	// corpus after its plan checks, so both comparison modes observe the same
	// representative storage. No synthetic row is used as execution authority.
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("publish isolated cost corpus for native comparison", err)
	}
	testNativeDeliveryOriginSendComparison(t, ctx, db, service, request)
}

func testNativeDeliveryOriginSendComparison(t *testing.T, ctx context.Context, db *pgx.Conn, service *SendService, request otp.SendRequest) {
	t.Helper()
	// Fresh verified destinations give each genuine Send a new family, rather
	// than clearing an existing budget, rewriting an original, or waiting out
	// cooldown. Both modes use the same existing account, flow, policy and pool.
	if _, err := db.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 SELECT 'AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','cost-phone-'||n,'phone','+35840125'||lpad(n::text,4,'0'),true,false,1,2,1,clock_timestamp()
 FROM generate_series(0,7) n`); err != nil {
		t.Fatal("prepare genuine comparison destinations", err)
	}
	var beforeOrigins int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&beforeOrigins); err != nil || beforeOrigins != 16385 {
		t.Fatal("native comparison lost representative origin corpus", err)
	}
	t.Log("native comparison methodology: same disposable database with 16384 synthetic cost-only originals plus one genuine original; one warmup and three measured genuine successful Sends per mode; within-pair mode order alternates; each sample uses a fresh verified destination and key; timings exclude fixture preparation, optional-table rename/restore and postcondition queries; no timing threshold")
	t.Log("native comparison limits: local warm-cache end-to-end Send durations, including normal crypto, audit, journal and delivery work; schema-switch plan invalidation and normal sample noise remain; these do not isolate successful INSERT server time, prove production latency, statistical significance or throughput under concurrency")
	var measured [2][]time.Duration
	ordinal := 0
	for sample := range 4 {
		modes := []bool{false, true}
		if sample%2 == 1 {
			modes = []bool{true, false}
		}
		for _, enabled := range modes {
			mode := "disabled"
			if enabled {
				mode = "enabled"
			}
			next := request
			var err error
			next.Destination, err = otp.NewDestinationInput(fmt.Sprintf("+35840125%04d", ordinal))
			if err != nil {
				t.Fatal(err)
			}
			next.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(fmt.Sprintf("native-origin-cost-%s-%d", mode, sample)))
			if err != nil {
				t.Fatal(err)
			}
			ordinal++
			var result otp.SendResult
			var elapsed time.Duration
			var sendErr, restoreErr error
			func() {
				if !enabled {
					// Missing optional projection is the native writer's supported
					// to_regclass fallback, not a bypass of a runtime guard. Renaming
					// retains every corpus row and constraint, restoring it before
					// postconditions and the next sample. No construction switch exists.
					if _, err := db.Exec(ctx, `ALTER TABLE otp_store.user_anonymize_delivery_origins RENAME TO native_origin_cost_disabled`); err != nil {
						t.Fatal("select supported missing-projection mode", err)
					}
					defer func() {
						cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
						defer stop()
						_, restoreErr = db.Exec(cleanup, `ALTER TABLE otp_store.native_origin_cost_disabled RENAME TO user_anonymize_delivery_origins`)
					}()
				}
				started := time.Now()
				result, sendErr = service.Send(ctx, next)
				elapsed = time.Since(started)
			}()
			if restoreErr != nil {
				t.Fatal("restore optional origin schema before next measurement", restoreErr)
			}
			if sendErr != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatalf("native comparison mode=%s sample=%d did not commit: outcome=%v error=%T", mode, sample, result.Outcome, sendErr)
			}
			command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			var challenges, deliveries, origins int
			if err := db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM otp_store.challenges WHERE tenant_id=$1 AND issue_command_id=$2 AND subject_id='' AND state='issued'),
 (SELECT count(*) FROM identity.delivery_intents WHERE deployment='deployment' AND tenant_id=$1 AND command_id=$2 AND effect_index=0 AND NOT no_op AND ciphertext IS NOT NULL),
 (SELECT count(*) FROM otp_store.user_anonymize_delivery_origins o
  JOIN identity.commands j ON (j.tenant_id,j.command_id,j.purpose,j.generation)=(o.tenant_id,o.command_id,o.command_purpose,o.command_generation)
  JOIN otp_store.challenges c ON (c.tenant_id,c.challenge_id,c.issue_command_id,c.issue_fingerprint)=(o.tenant_id,o.challenge_id,o.command_id,o.command_fingerprint)
  JOIN identity.delivery_intents d ON d.deployment='deployment' AND (d.tenant_id,d.command_id,d.effect_id,d.effect_index)=(o.tenant_id,o.command_id,o.effect_id,o.effect_index)
  WHERE o.tenant_id=$1 AND o.command_id=$2 AND o.user_id='AAAAAAAAAAAAAAAAAAAAAg' AND j.state='committed')`, string(request.TenantID), command).Scan(&challenges, &deliveries, &origins); err != nil {
				t.Fatal("read genuine comparison commit shape", err)
			}
			wantOrigins := 0
			if enabled {
				wantOrigins = 1
			}
			if challenges != 1 || deliveries != 1 || origins != wantOrigins {
				t.Fatalf("native comparison mode=%s sample=%d split shape: challenges=%d delivery=%d origins=%d", mode, sample, challenges, deliveries, origins)
			}
			if sample > 0 {
				measured[wantOrigins] = append(measured[wantOrigins], elapsed)
			}
			t.Logf("native comparison mode=%s sample=%d warmup=%t elapsed=%s committed_challenges=%d encrypted_deliveries=%d exact_origins=%d", mode, sample, sample == 0, elapsed, challenges, deliveries, origins)
		}
	}
	var afterOrigins int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&afterOrigins); err != nil || afterOrigins != beforeOrigins+4 {
		t.Fatal("native comparison rewrote corpus or projected disabled samples", err)
	}
	t.Logf("native comparison measured durations disabled=%v enabled=%v; successful native writes are included only in enabled Send samples; no standalone successful INSERT EXPLAIN claim", measured[0], measured[1])
}

func testNativeDeliveryOriginDiscovery(t *testing.T, ctx context.Context, db *pgx.Conn, service *SendService, request otp.SendRequest, original identity.CommandID) {
	t.Helper()
	const tenant, user, other = "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg", "AAAAAAAAAAAAAAAAAAAABA"
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, other); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES($1,$2,'other-phone','phone','+358401234568',true,true,1,2,1,clock_timestamp())`, tenant, other); err != nil {
		t.Fatal(err)
	}
	otherRequest := request
	otherRequest.Destination, _ = otp.NewDestinationInput("+358401234568")
	otherRequest.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("other-account-sms-origin"))
	otherResult, err := service.Send(ctx, otherRequest)
	if err != nil || otherResult.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("other account native Send did not commit", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES($1,$2,'second-phone','phone','+358401234569',true,false,1,2,1,clock_timestamp())`, tenant, user); err != nil {
		t.Fatal(err)
	}
	secondRequest := request
	secondRequest.Destination, _ = otp.NewDestinationInput("+358401234569")
	secondRequest.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("same-account-second-sms-origin"))
	secondResult, err := service.Send(ctx, secondRequest)
	if err != nil || secondResult.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("same account second native Send did not commit", err)
	}
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 12}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 500 {
			if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	// This fixture supplies trusted pending admission to the real kernel lock;
	// it does not claim to exercise password proof or anonymization initiation.
	admission, _ := identity.NewCommandID()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(admission))
	oldKey, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	cascade, _ := identity.NewCascadeID()
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(admission)))
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{17}}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{key, oldKey}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{key, oldKey}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true WHERE tenant_id=$1 AND user_id=$2`, []any{tenant, user}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending' FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{tenant, user, string(cascade), key, contract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint) VALUES($1,$2,1,0,'identity/delivery',1,$3)`, []any{tenant, string(cascade), contract.Fingerprint[:]}},
	} {
		if _, err := db.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("native consumer fixture", err)
		}
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/delivery", Contract: contract, RetentionPolicyVersion: 1}
	read := func(selected kernel.UserAnonymizeCascadeScope, pin kernel.UserAnonymizeConsumerSelection, after identity.CommandID) (UserAnonymizeDeliveryOrigins, error) {
		t.Helper()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		return ReadUserAnonymizeDeliveryOrigins(ctx, tx, "otp_store", selected, pin, after, 1)
	}
	held, err := read(scope, selection, "")
	if err != nil || !held.Held || len(held.Origins) != 0 || held.More || held.NextAfter != "" {
		t.Fatal("hold disclosed original origins", err)
	}
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
		t.Fatal(err)
	}
	page, err := read(scope, selection, "")
	if err != nil || page.Held || !page.More || len(page.Origins) != 1 || page.NextAfter != page.Origins[0].CommandID || page.Origins[0].CommandFingerprint == ([32]byte{}) || page.Origins[0].CommandGeneration == 0 {
		t.Fatal("admitted discovery did not select only exact original account", err)
	}
	tail, err := read(scope, selection, page.NextAfter)
	if err != nil || tail.More || tail.Held || len(tail.Origins) != 1 || tail.NextAfter != tail.Origins[0].CommandID || tail.NextAfter == page.NextAfter {
		t.Fatal("origin cursor repeated original", err)
	}
	first, last := page.Origins[0], tail.Origins[0]
	if first.CommandID != original {
		first, last = last, first
	}
	if first.CommandID != original || last.CommandID != secondResult.CommandID {
		t.Fatal("origin page omitted native account origin or included other account")
	}
	empty, err := read(scope, selection, tail.NextAfter)
	if err != nil || empty.More || len(empty.Origins) != 0 || empty.NextAfter != tail.NextAfter {
		t.Fatal("exhausted origin cursor repeated work", err)
	}
	for _, mutate := range []func(*kernel.UserAnonymizeCascadeScope, *kernel.UserAnonymizeConsumerSelection){
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) { s.Generation++ },
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) { s.UserID = other },
		func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeConsumerSelection) {
			p.Contract.Fingerprint = [32]byte{18}
		},
		func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeConsumerSelection) {
			p.RetentionPolicyVersion++
		},
	} {
		s, p := scope, selection
		mutate(&s, &p)
		denied, err := read(s, p, "")
		if err == nil || len(denied.Origins) != 0 || denied.NextAfter != "" {
			t.Fatal("wrong native admission disclosed origins")
		}
	}
	for _, statement := range []string{
		`UPDATE otp_store.user_anonymize_delivery_origins SET user_id='AAAAAAAAAAAAAAAAAAAABA'`,
		`DELETE FROM otp_store.user_anonymize_delivery_origins`,
		`TRUNCATE otp_store.user_anonymize_delivery_origins`,
	} {
		if _, err := db.Exec(ctx, statement); err == nil {
			t.Fatal("immutable origin changed")
		}
	}
	var count int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE ciphertext IS NOT NULL`).Scan(&count); err != nil || count != 3 {
		t.Fatal("discovery erased delivery custody", err)
	}
	var fingerprint []byte
	if err := db.QueryRow(ctx, `SELECT command_fingerprint FROM otp_store.user_anonymize_delivery_origins WHERE command_id=$1`, oldKey).Scan(&fingerprint); err != nil || !bytes.Equal(fingerprint, first.CommandFingerprint[:]) {
		t.Fatal("discovery changed original fingerprint", err)
	}
}

func testNativeDeliveryOriginMFALoginSwap(t *testing.T, ctx context.Context, db *pgx.Conn, service *SendService, request otp.SendRequest, original otp.SendResult) {
	t.Helper()
	readiness := func(stage string, wantAdmitted bool) {
		t.Helper()
		var installed, admitted bool
		if err := db.QueryRow(ctx, userAnonymizeDeliveryOriginsMFALoginReadySQL, `"otp_store".user_anonymize_delivery_origins`, kernel.OTPDeliveryOriginPurposeCheck, kernel.OTPDeliveryOriginOriginalPurposeCheck, kernel.OTPDeliveryOriginTemporaryPurposeCheck).Scan(&installed, &admitted); err != nil || !installed || admitted != wantAdmitted {
			t.Fatalf("%s: MFA login origin readiness installed=%v admitted=%v error=%v", stage, installed, admitted, err)
		}
	}
	// The real-send oracle for the purpose check (refused before the swap,
	// recorded after it) runs on genuine MFA login sends in Reference's
	// password login send integration; this row proves the populated swap.
	readiness("before the swap", false)
	steps, err := (UserAnonymizeDeliveryOriginsMFALoginMigrationSource{Schema: "otp_store", Version: 105, ValidationVersion: 106, SwapVersion: 107}).Load(ctx)
	if err != nil || len(steps) != 3 {
		t.Fatal("MFA login widening unavailable", err)
	}
	for i, step := range steps {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("MFA login widening step failed", step.Name(), err)
		}
		readiness(step.Name(), i == len(steps)-1)
	}
	if _, err := db.Exec(ctx, `UPDATE otp_store.user_anonymize_delivery_origins SET command_purpose='identity.other'`); err == nil {
		t.Fatal("widened projection lost its immutability guard")
	}
	var origins int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins WHERE command_purpose='identity.otp.send'`).Scan(&origins); err != nil || origins != 1 {
		t.Fatal("swap changed the retained origin", origins, err)
	}
	again, err := service.Send(ctx, request)
	if err != nil || again != original {
		t.Fatal("swap changed the original replay", err)
	}
}
