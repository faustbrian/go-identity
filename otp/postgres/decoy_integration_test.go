//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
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
	// The public send scenario installs DecoyChallengeMigrationSource with its base
	// store: every send can be suppressed, so decoy storage is required.
	if err := RequireDecoyStorage(ctx, pool, "otp_store"); err != nil {
		var col, body bool
		var triggers, index string
		_ = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='otp_store.challenges'::regclass AND a.attname='decoy' AND a.attnotnull),
 EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid='otp_store.guard_otp_decoy_challenge()'::regprocedure AND p.prosrc=$1),
 (SELECT string_agg(t.tgname||':'||t.tgtype::text||':'||(t.tgqual IS NOT NULL)::text||':'||t.tgenabled::text,' ') FROM pg_catalog.pg_trigger t WHERE t.tgrelid='otp_store.challenges'::regclass AND NOT t.tgisinternal),
 (SELECT coalesce(string_agg(i.indisvalid::text||'/'||i.indisready::text,' '),'none') FROM pg_catalog.pg_index i WHERE i.indexrelid=pg_catalog.to_regclass('otp_store.otp_decoy_expiry'))`, decoyGuardBody()).Scan(&col, &body, &triggers, &index)
		var src string
		_ = db.QueryRow(ctx, `SELECT prosrc FROM pg_catalog.pg_proc WHERE oid='otp_store.guard_otp_decoy_challenge()'::regprocedure`).Scan(&src)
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
	// The migration seeds both watermarks at install time, past the real
	// history; these backdated clones need them rewound.
	var seeded bool
	if err := db.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(position_at > pg_catalog.clock_timestamp()-interval '1 hour') FROM otp_store.otp_decoy_purge_cursors`).Scan(&seeded); err != nil || !seeded {
		t.Fatal("the purge watermarks did not start at install time", err)
	}
	if _, err := db.Exec(ctx, `UPDATE otp_store.otp_decoy_purge_cursors SET position_at='-infinity'`); err != nil {
		t.Fatal(err)
	}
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
	// Real challenges are permanent, so a long history of them precedes every
	// due decoy. From a fresh watermark each call reads at most its limit per
	// branch, never rereads a page, and reaches the decoys behind 200 real
	// rows within ceil(200/64)+1 calls.
	if _, err := db.Exec(ctx, `UPDATE otp_store.otp_decoy_purge_cursors SET position_at='-infinity',tenant_id='',challenge_id=''`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `WITH ids AS (SELECT g,substring(pg_catalog.sha256(('watermark-'||g)::bytea) FROM 1 FOR 16) AS id FROM pg_catalog.generate_series(1,200) g)
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT id,$1,'identity.otp.send',pg_catalog.sha256(id),1,'\x01' FROM ids`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT substring(pg_catalog.sha256(('watermark-'||g)::bytea) FROM 1 FOR 16),$1,'identity.otp.send' FROM pg_catalog.generate_series(1,200) g`, tenant); err != nil {
		t.Fatal(err)
	}
	if tag, err := db.Exec(ctx, `INSERT INTO otp_store.challenges SELECT (pg_catalog.jsonb_populate_record(NULL::otp_store.challenges,
 pg_catalog.to_jsonb(c) || pg_catalog.jsonb_build_object('challenge_id','watermark-'||pg_catalog.lpad(g::text,3,'0'),
 'issue_command_id','\x'||encode(substring(pg_catalog.sha256(('watermark-'||g)::bytea) FROM 1 FOR 16),'hex'),
 'scope_digest','\x'||encode(pg_catalog.sha256(('watermark-'||g)::bytea),'hex'),'state','issued','version',1,'used_attempts',0,'failed_attempts',0,'checks',0,
 'issued_at',pg_catalog.clock_timestamp()-interval '5 days'+g*interval '1 second','expires_at',pg_catalog.clock_timestamp()-interval '5 days'+g*interval '1 second'+interval '1 minute',
 'terminal_at',NULL,'reserved_at',NULL,'decoy',false,'consumer_command_id',NULL,'consumer_purpose',NULL,'consumer_fingerprint',NULL,'consumer_generation',NULL,
 'consumer_attempt_id',NULL,'consumer_attempt_fingerprint',NULL,'consumer_issuer_version',NULL))).*
 FROM (SELECT * FROM otp_store.challenges WHERE tenant_id=$1 AND send_family_digest IS NOT NULL ORDER BY issued_at LIMIT 1) c, pg_catalog.generate_series(1,200) g`, tenant); err != nil || tag.RowsAffected() != 200 {
		t.Fatal("seed real challenge history", err)
	}
	clone(130, true, now+"-interval '4 days'")
	clone(131, true, now+"-interval '4 days'")
	position := func() string {
		t.Helper()
		var id string
		if err := db.QueryRow(ctx, `SELECT challenge_id FROM otp_store.otp_decoy_purge_cursors WHERE branch=1`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	for call, want := range []string{"watermark-064", "watermark-128", "watermark-192"} {
		if n, err := PurgeExpiredOTPDecoys(ctx, pool, "otp_store", 64); err != nil || n != 0 || position() != want {
			t.Fatal("a purge page read past its limit or reread a page", call, n, err, position())
		}
	}
	// The last page holds the history's tail, both decoys and the real
	// challenge from three days ago, the newest row past its grace.
	if n, err := PurgeExpiredOTPDecoys(ctx, pool, "otp_store", 64); err != nil || n != 2 || position() != real {
		t.Fatal("the purge did not reach the decoys behind the real history", n, err, position())
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges WHERE challenge_id LIKE 'watermark-%'`).Scan(&remaining); err != nil || remaining != 200 {
		t.Fatal("the paged purge removed a real challenge", remaining, err)
	}
	// Only DecoyChallengeMigrationSource's shape is ready: the superseded
	// DecoyMigrationSource's object names are not accepted.
	if _, err := db.Exec(ctx, `ALTER TRIGGER otp_challenge_decoy_challenge_guard ON otp_store.challenges RENAME TO otp_challenge_decoy_guard`); err != nil {
		t.Fatal(err)
	}
	if err := RequireDecoyStorage(ctx, pool, "otp_store"); err == nil {
		t.Fatal("decoy storage verified with the superseded source's trigger name")
	}
	if _, err := db.Exec(ctx, `ALTER TRIGGER otp_challenge_decoy_guard ON otp_store.challenges RENAME TO otp_challenge_decoy_challenge_guard`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `DROP TRIGGER otp_challenge_delete_guard ON otp_store.challenges`); err != nil {
		t.Fatal(err)
	}
	if err := RequireDecoyStorage(ctx, pool, "otp_store"); err == nil {
		t.Fatal("decoy storage verified without its delete guard")
	}
}

// TestNativeOTPDecoySuppressedSend proves a suppressed send with decoys keeps
// exactly one never-delivered decoy challenge, written through the real
// issuance writer, and is limited exactly like a real send.
func TestNativeOTPDecoySuppressedSend(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{suppressed: true, decoySend: true})
}

func testNativeOTPDecoySend(t *testing.T, ctx context.Context, db *pgx.Conn, service *SendService, request otp.SendRequest, command identity.CommandID) {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var decoy bool
	var state, subject string
	var family []byte
	if err := db.QueryRow(ctx, `SELECT decoy,state,subject_id,send_family_digest FROM otp_store.challenges WHERE issue_command_id=$1`, key).Scan(&decoy, &state, &subject, &family); err != nil || !decoy || state != "issued" || subject != "" || len(family) != 32 {
		t.Fatal("a suppressed send did not keep exactly one issued, subjectless decoy in its send family", err, decoy, state, subject)
	}
	var sends int
	if err := db.QueryRow(ctx, `SELECT cardinality(sent_at) FROM otp_store.send_families WHERE scope_digest=$1`, family).Scan(&sends); err != nil || sends != 1 {
		t.Fatal("the decoy did not charge its send family exactly once", sends, err)
	}
	again := request
	again.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("native-anonymous-sms-origin-again"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Send(ctx, again); err == nil {
		t.Fatal("a second suppressed send inside the resend interval was not limited like a real send")
	}
	var challenges int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges`).Scan(&challenges); err != nil || challenges != 1 {
		t.Fatal("a limited suppressed send still wrote a decoy", challenges, err)
	}
}
