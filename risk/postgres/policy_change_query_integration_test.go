//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type riskPolicyQuerySample struct {
	sql      string
	args     []any
	duration time.Duration
	affected int64
	failed   bool
}
type riskPolicyQueryTrace struct {
	mu      sync.Mutex
	samples []riskPolicyQuerySample
}
type riskPolicyQueryStart struct {
	sample riskPolicyQuerySample
	at     time.Time
}
type riskPolicyQueryContextKey struct{}

func (t *riskPolicyQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	current := strings.HasPrefix(data.SQL, "SELECT revision::text,generation::text,policy_version::text,settings_digest FROM ")
	change := strings.HasPrefix(data.SQL, "UPDATE ") && strings.Contains(data.SQL, ".risk_policies SET policy_version=")
	effect := strings.HasPrefix(data.SQL, "INSERT INTO ") && strings.Contains(data.SQL, ".risk_policy_changes(") || strings.HasPrefix(data.SQL, "SELECT before_policy_version::text,")
	if !current && !change && !effect {
		return ctx
	}
	return context.WithValue(ctx, riskPolicyQueryContextKey{}, riskPolicyQueryStart{sample: riskPolicyQuerySample{sql: data.SQL, args: append([]any(nil), data.Args...)}, at: time.Now()})
}
func (t *riskPolicyQueryTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	start, ok := ctx.Value(riskPolicyQueryContextKey{}).(riskPolicyQueryStart)
	if !ok {
		return
	}
	start.sample.duration = time.Since(start.at)
	start.sample.affected = data.CommandTag.RowsAffected()
	start.sample.failed = data.Err != nil
	t.mu.Lock()
	t.samples = append(t.samples, start.sample)
	t.mu.Unlock()
}

func riskPolicyTracePool(t *testing.T, ctx context.Context, original *database.Pool) (*database.Pool, *riskPolicyQueryTrace) {
	t.Helper()
	trace := &riskPolicyQueryTrace{}
	pool, err := database.Connect(ctx, database.Config{DSN: os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN"), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = original.Raw().Config().ConnConfig.Database
		c.ConnConfig.Tracer = trace
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	return pool, trace
}

func riskPolicyQueryVolume(t *testing.T, ctx context.Context, pool *database.Pool, c RiskPolicyChangeConfig) {
	t.Helper()
	// This finite owner has at most one selected aggregate per tenant. Populate
	// independent synthetic genesis metadata only: no fake command/effect history.
	digest := c.Current.Binding().Digest()
	_, err := pool.Raw().Exec(ctx, `INSERT INTO risk_store.risk_policies(tenant_id,risk_policy_id,authorization_policy_id,authorization_policy_version,authority_namespace,digest_key_reference,digest_key_generation,policy_version,settings_digest,generation,revision)
SELECT rtrim(translate(encode(decode(lpad(to_hex(i),32,'0'),'hex'),'base64'),'+/','-_'),'='),decode(lpad(to_hex(i),32,'0'),'hex'),$1,$2::text::numeric,$3,$4,$5,$6::text::numeric,$7,1,1 FROM generate_series(1,5000) AS i`, c.PolicyID, fmt.Sprint(c.PolicyVersion), c.AuthorityNamespace, c.DigestKeyReference, int64(c.DigestKeyGeneration), fmt.Sprint(c.Current.Binding().Version()), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE risk_store.risk_policies; ANALYZE risk_store.risk_policy_changes`); err != nil {
		t.Fatal(err)
	}
}

func riskPolicyQueryEvidence(t *testing.T, ctx context.Context, pool *database.Pool, a *RiskPolicyChangeAuthority, trace *riskPolicyQueryTrace, commandID []byte) {
	t.Helper()
	trace.mu.Lock()
	samples := append([]riskPolicyQuerySample(nil), trace.samples...)
	trace.mu.Unlock()
	seen := map[string]bool{}
	var total time.Duration
	for _, sample := range samples {
		total += sample.duration
		if seen[sample.sql] {
			continue
		}
		seen[sample.sql] = true
		types := make([]string, len(sample.args))
		for i, arg := range sample.args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("captured pool current-state SQL=%s binding-types=%v actual-affected=%d observed-client-duration=%s failed=%t", sample.sql, types, sample.affected, sample.duration, sample.failed)
		rows, err := pool.Raw().Query(ctx, "EXPLAIN (COSTS OFF) "+sample.sql, sample.args...)
		if err != nil {
			t.Fatal("exact native statement plan", err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			t.Log("plan:", line)
		}
		if rows.Err() != nil {
			rows.Close()
			t.Fatal(rows.Err())
		}
		rows.Close()
	}
	// Original Work deliberately uses PgConn.ExecParams and a fixed codec map,
	// bypassing pgx QueryTracer. This trace proves only the actual pool read;
	// TestRiskPolicyQueriesPostgres measures unchanged Work SQL with its native
	// explicit OIDs rather than pretending those statements were captured here.
	if len(seen) == 0 {
		t.Fatal("missing actual pool current-policy read")
	}
	var server string
	var policies, effects int
	if err := pool.Raw().QueryRow(ctx, `SHOW server_version`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM risk_store.risk_policies),(SELECT count(*) FROM risk_store.risk_policy_changes)`).Scan(&policies, &effects); err != nil {
		t.Fatal(err)
	}
	t.Logf("query context PostgreSQL=%s primary-policies=%d native-effects=%d pool-read-statements=%d cumulative-observed-client-duration=%s; synthetic genesis density only, not production-scale effect history", server, policies, effects, len(samples), total)
	for _, match := range []bool{true, false} {
		args := a.profileArgs()
		if !match {
			args[1] = bytesOfPolicyMissingID()
		}
		for repetition := range 3 {
			rows, err := pool.Raw().Query(ctx, "EXPLAIN (ANALYZE,BUFFERS,COSTS OFF) "+a.currentSQL(false), args...)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				t.Logf("primary match=%t sample=%d %s", match, repetition, line)
			}
			if rows.Err() != nil {
				rows.Close()
				t.Fatal(rows.Err())
			}
			rows.Close()
		}
	}
	for _, sample := range samples {
		if !strings.HasPrefix(sample.sql, "SELECT before_policy_version::text,") {
			continue
		}
		for _, match := range []bool{true, false} {
			args := append([]any(nil), sample.args...)
			args[len(args)-1] = commandID
			if !match {
				args[len(args)-1] = bytesOfPolicyMissingID()
			}
			for repetition := range 3 {
				rows, err := pool.Raw().Query(ctx, "EXPLAIN (ANALYZE,BUFFERS,COSTS OFF) "+sample.sql, args...)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					var line string
					if err := rows.Scan(&line); err != nil {
						rows.Close()
						t.Fatal(err)
					}
					t.Logf("effect match=%t sample=%d %s", match, repetition, line)
				}
				if rows.Err() != nil {
					rows.Close()
					t.Fatal(rows.Err())
				}
				rows.Close()
			}
		}
		break
	}
}

func explainRiskPolicyNative(t *testing.T, ctx context.Context, tx pgx.Tx, name, statement string, args []any) {
	t.Helper()
	// These are exactly the three parameter types used by this owner. Match
	// Kernel work_values.go's fresh fixed map/OIDs and binary format; never use
	// server inference or caller-installed codecs to hide a binding mismatch.
	codecs := pgtype.NewMap()
	values := make([][]byte, len(args))
	oids := make([]uint32, len(args))
	formats := make([]int16, len(args))
	types := make([]string, len(args))
	for i, arg := range args {
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case []byte:
			oids[i] = pgtype.ByteaOID
		case int64:
			oids[i] = pgtype.Int8OID
		default:
			t.Fatalf("unexpected native policy argument type %T", arg)
		}
		formats[i] = pgtype.BinaryFormatCode
		types[i] = fmt.Sprintf("%T", arg)
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE,BUFFERS,COSTS OFF) "+statement, values, oids, formats, nil))
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		t.Logf("%s %s", name, line)
	}
	if rows.Err() != nil {
		rows.Close()
		t.Fatal(rows.Err())
	}
	rows.Close()
	t.Logf("direct unchanged Work SQL name=%s text=%s Go-types=%v OIDs=%v binary-formats=%v client-duration=%s (not a QueryTracer capture)", name, statement, types, oids, formats, time.Since(start))
}

func TestRiskPolicyQueriesPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	pool, change, config, trace := riskPolicyProductionFixture(t, ctx)
	a := config.Authority
	riskPolicyQueryVolume(t, ctx, pool, a.config)
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := change.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := change.plan(command)
	if err != nil {
		t.Fatal(err)
	}
	s, event, epoch, before, err := a.decode(command)
	if err != nil {
		t.Fatal(err)
	}
	// Reserve one authentic original command through the existing Coordinator
	// solely to supply the real native binding and FK. No fake journal/effect
	// history is seeded and no mutation/audit/outbox authority is asserted here.
	_, result, err := change.coordinator.ReserveCommand(ctx, s.Binding, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("original query-sample binding", err)
	}
	commandID, _ := base64.RawURLEncoding.DecodeString(string(id))
	eventID, _ := base64.RawURLEncoding.DecodeString(string(event))
	actor, _ := base64.RawURLEncoding.DecodeString(string(s.Binding.ActorID))
	current, next := a.config.Current.Binding(), a.config.Next.Binding()
	beforeSettings, settings := current.Digest(), next.Digest()
	args := append(a.profileArgs(), strconv.FormatUint(current.Version(), 10), strconv.FormatUint(next.Version(), 10), beforeSettings[:], settings[:],
		strconv.FormatUint(a.config.Generation, 10), strconv.FormatUint(a.config.Generation+1, 10), strconv.FormatUint(before, 10), strconv.FormatUint(before+1, 10), commandID, eventID, actor, strconv.FormatUint(epoch, 10))
	// Statement text and argument order are unchanged from policy_change_work.go
	// ApplyFeature/effect. This direct bounded plan path is necessary because
	// Work uses ExecParams, not the ordinary pgx tracer/prepared query path.
	update := `UPDATE ` + a.schema + `.risk_policies SET policy_version=$9::text::numeric,settings_digest=$11,generation=$13::text::numeric,revision=$15::text::numeric,last_command_id=$16,last_event_id=$17
WHERE tenant_id=$1 AND risk_policy_id=$2 AND authorization_policy_id=$3 AND authorization_policy_version=$4::text::numeric AND authority_namespace=$5 AND digest_key_reference=$6 AND digest_key_generation=$7
AND policy_version=$8::text::numeric AND settings_digest=$10 AND generation=$12::text::numeric AND revision=$14::text::numeric`
	insert := `INSERT INTO ` + a.schema + `.risk_policy_changes(tenant_id,risk_policy_id,authorization_policy_id,authorization_policy_version,authority_namespace,digest_key_reference,digest_key_generation,
before_policy_version,policy_version,before_settings_digest,settings_digest,before_generation,after_generation,before_version,after_version,command_id,event_id,actor_id,actor_epoch)
VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7,$8::text::numeric,$9::text::numeric,$10,$11,$12::text::numeric,$13::text::numeric,$14::text::numeric,$15::text::numeric,$16,$17,$18,$19::text::numeric)`
	effect := `SELECT before_policy_version::text,policy_version::text,before_settings_digest,settings_digest,before_generation::text,after_generation::text,before_version::text,after_version::text,event_id,actor_id,actor_epoch::text
FROM ` + a.schema + `.risk_policy_changes WHERE tenant_id=$1 AND risk_policy_id=$2 AND authorization_policy_id=$3 AND authorization_policy_version=$4::text::numeric AND authority_namespace=$5 AND digest_key_reference=$6 AND digest_key_generation=$7 AND command_id=$8`
	for repetition := range 3 {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = tx.Rollback(cleanup)
			}()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'`); err != nil {
				t.Fatal(err)
			}
			explainRiskPolicyNative(t, ctx, tx, fmt.Sprintf("primary-share-match-%d", repetition), a.currentSQL(true), a.profileArgs())
			missing := a.profileArgs()
			missing[1] = bytesOfPolicyMissingID()
			explainRiskPolicyNative(t, ctx, tx, fmt.Sprintf("primary-share-miss-%d", repetition), a.currentSQL(true), missing)
			explainRiskPolicyNative(t, ctx, tx, fmt.Sprintf("policy-CAS-%d", repetition), update, args[:17])
			explainRiskPolicyNative(t, ctx, tx, fmt.Sprintf("native-effect-insert-%d", repetition), insert, args)
			effectArgs := append(a.profileArgs(), commandID)
			explainRiskPolicyNative(t, ctx, tx, fmt.Sprintf("native-effect-match-%d", repetition), effect, effectArgs)
			effectArgs[len(effectArgs)-1] = bytesOfPolicyMissingID()
			explainRiskPolicyNative(t, ctx, tx, fmt.Sprintf("native-effect-miss-%d", repetition), effect, effectArgs)
			var effects int
			var generation string
			if err := tx.QueryRow(ctx, `SELECT generation::text,(SELECT count(*) FROM risk_store.risk_policy_changes) FROM risk_store.risk_policies WHERE tenant_id=$1`, string(a.config.TenantID)).Scan(&generation, &effects); err != nil || generation != "2" || effects != 1 {
				t.Fatal("exact native SQL did not execute its expected provisional effect", err)
			}
		}()
	}
	observed, err := change.CurrentPolicy(ctx)
	if err != nil || observed.Generation() != 1 || observed.Binding() != a.config.Current.Binding() {
		t.Fatal("query sampling escaped rollback", err)
	}
	var effects int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.risk_policy_changes`).Scan(&effects); err != nil || effects != 0 {
		t.Fatal("query-only probe published native effects", err)
	}
	riskPolicyQueryEvidence(t, ctx, pool, a, trace, commandID)
}

func bytesOfPolicyMissingID() []byte {
	return []byte{0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe}
}
