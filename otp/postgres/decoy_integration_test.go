//go:build integration

package postgres

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// TestNativeOTPDecoyStorage installs the decoy extension over a committed
// native send and proves the database guarantees: a decoy can never reserve,
// carry consumer custody or a metered check, its marker never changes, only
// its attempt counters move, a real challenge and an unexpired decoy cannot be
// deleted, and the purge removes only decoys past their grace.
func TestNativeOTPDecoyStorage(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{decoy: true})
}

func testNativeOTPDecoyStorage(t *testing.T, ctx context.Context, db *pgx.Conn, pool *database.Pool) {
	t.Helper()
	const tenant = "AAAAAAAAAAAAAAAAAAAAAQ"
	if err := RequireDecoyStorage(ctx, pool, "otp_store"); err == nil {
		t.Fatal("decoy storage verified before its migration")
	}
	source, err := (DecoyMigrationSource{Schema: "otp_store", Version: 120}).Load(ctx)
	if err != nil || len(source) != 2 {
		t.Fatal("decoy migration source", err)
	}
	for _, m := range source {
		if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal("decoy migration", m.Version(), err)
		}
	}
	if err := RequireDecoyStorage(ctx, pool, "otp_store"); err != nil {
		var col, body bool
		var triggers, index string
		_ = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='otp_store.challenges'::regclass AND a.attname='decoy' AND a.attnotnull),
 EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid='otp_store.guard_otp_decoy()'::regprocedure AND p.prosrc=$1),
 (SELECT string_agg(t.tgname||':'||t.tgtype::text||':'||(t.tgqual IS NOT NULL)::text||':'||t.tgenabled::text,' ') FROM pg_catalog.pg_trigger t WHERE t.tgrelid='otp_store.challenges'::regclass AND NOT t.tgisinternal),
 (SELECT coalesce(string_agg(i.indisvalid::text||'/'||i.indisready::text,' '),'none') FROM pg_catalog.pg_index i WHERE i.indexrelid=pg_catalog.to_regclass('otp_store.otp_decoy_expiry'))`, decoyGuardBody()).Scan(&col, &body, &triggers, &index)
		var src string
		_ = db.QueryRow(ctx, `SELECT prosrc FROM pg_catalog.pg_proc WHERE oid='otp_store.guard_otp_decoy()'::regprocedure`).Scan(&src)
		t.Fatal("installed decoy storage not verified", err, col, body, triggers, index, len(src), len(decoyGuardBody()), src[:20], decoyGuardBody()[:20])
	}
	clone := func(n byte, decoy bool, issued string) string {
		t.Helper()
		issue := otpCommand(t, ctx, db, tenant, n)
		id := "decoy-" + hex.EncodeToString([]byte{n})
		if tag, err := db.Exec(ctx, `INSERT INTO otp_store.challenges SELECT (pg_catalog.jsonb_populate_record(NULL::otp_store.challenges,
 pg_catalog.to_jsonb(c) || pg_catalog.jsonb_build_object('challenge_id',$1::text,'issue_command_id','\x'||encode($2,'hex'),
 'scope_digest','\x'||encode(pg_catalog.sha256($2),'hex'),'state','issued','version',1,'used_attempts',0,'failed_attempts',0,'checks',0,
 'issued_at',`+issued+`,'expires_at',`+issued+`+interval '1 minute','terminal_at',NULL,'reserved_at',NULL,'decoy',$4::boolean,
 'consumer_command_id',NULL,'consumer_purpose',NULL,'consumer_fingerprint',NULL,'consumer_generation',NULL,'consumer_attempt_id',NULL,
 'consumer_attempt_fingerprint',NULL,'consumer_issuer_version',NULL))).*
 FROM otp_store.challenges c WHERE c.tenant_id=$3 AND c.send_family_digest IS NOT NULL ORDER BY c.issued_at LIMIT 1`, id, issue, tenant, decoy); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("clone native challenge", err)
		}
		return id
	}
	refused := func(name, sql, message string, args ...any) {
		t.Helper()
		if tag, err := db.Exec(ctx, sql, args...); err == nil || !strings.Contains(err.Error(), message) {
			var decoy *bool
			var state *string
			_ = db.QueryRow(ctx, `SELECT decoy,state FROM otp_store.challenges WHERE challenge_id=$1`, args[0]).Scan(&decoy, &state)
			t.Fatal(name, err, tag.RowsAffected(), decoy, state)
		}
	}
	now := "pg_catalog.clock_timestamp()"
	live := clone(121, true, now)
	refused("a decoy reserved", `UPDATE otp_store.challenges SET state='reserved',version=version+1,used_attempts=1,consumer_command_id=$2,consumer_purpose='identity.otp.send',
 consumer_fingerprint=pg_catalog.sha256($2),consumer_generation=1,consumer_attempt_id='AQEBAQEBAQEBAQEBAQEBAQ',consumer_attempt_fingerprint=pg_catalog.sha256('attempt'),
 consumer_issuer_version=1,reserved_at=pg_catalog.clock_timestamp() WHERE challenge_id=$1`, "OTP decoy cannot verify", live, otpCommand(t, ctx, db, tenant, 122))
	refused("a decoy took a metered check", `UPDATE otp_store.challenges SET version=version+1,used_attempts=1,checks=1 WHERE challenge_id=$1`, "OTP decoy cannot verify", live)
	refused("a decoy marker changed", `UPDATE otp_store.challenges SET decoy=false WHERE challenge_id=$1`, "OTP decoy marker immutable", live)
	if _, err := db.Exec(ctx, `UPDATE otp_store.challenges SET version=version+1,used_attempts=1,failed_attempts=1 WHERE challenge_id=$1`, live); err != nil {
		t.Fatal("a decoy's attempt counters did not move like a real challenge's", err)
	}
	refused("a real challenge became a decoy", `UPDATE otp_store.challenges SET decoy=true WHERE challenge_id=$1`, "OTP decoy marker immutable", clone(123, false, now))
	real := clone(124, false, now+"-interval '3 days'")
	refused("a real challenge was deleted", `DELETE FROM otp_store.challenges WHERE challenge_id=$1`, "OTP custody retention required", real)
	refused("an unexpired decoy was deleted", `DELETE FROM otp_store.challenges WHERE challenge_id=$1`, "OTP custody retention required", live)
	graced := clone(125, true, now+"-interval '3 days'")
	recent := clone(126, true, now+"-interval '10 minutes'")
	if _, err := PurgeExpiredOTPDecoys(ctx, pool, "otp_store", 0); err == nil {
		t.Fatal("an unbounded purge was accepted")
	}
	purged, err := PurgeExpiredOTPDecoys(ctx, pool, "otp_store", 256)
	if err != nil || purged != 1 {
		t.Fatal("the purge did not remove exactly the decoy past its grace", purged, err)
	}
	var remaining int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges WHERE challenge_id=ANY($1)`, []string{live, real, recent, graced}).Scan(&remaining); err != nil || remaining != 3 {
		t.Fatal("the purge touched a real challenge or a decoy within its grace", remaining, err)
	}
	if again, err := PurgeExpiredOTPDecoys(ctx, pool, "otp_store", 256); err != nil || again != 0 {
		t.Fatal("a repeated purge was not empty", again, err)
	}
	if _, err := db.Exec(ctx, `DROP TRIGGER otp_challenge_delete_guard ON otp_store.challenges`); err != nil {
		t.Fatal(err)
	}
	if err := RequireDecoyStorage(ctx, pool, "otp_store"); err == nil {
		t.Fatal("decoy storage verified without its delete guard")
	}
}
