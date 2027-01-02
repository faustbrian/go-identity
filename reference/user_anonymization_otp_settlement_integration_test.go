//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

const referenceOTPCompletionKeyVersion = 44

// configureReferenceOTPCompletion selects the identity/otp completion on the
// graph's composed OTP store.
func configureReferenceOTPCompletion(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OTP == nil || c.UserAnonymization == nil {
		t.Fatal("the OTP completion needs the composed OTP store and user anonymization")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceOTPCompletionKeyVersion, [32]byte{0x44})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.OTPCompletion = &reference.UserAnonymizationOTPCompletionConfig{
		CurrentKeyVersion: referenceOTPCompletionKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceOTPCompletionKeyVersion: key},
	}
}

// proveReferenceOTPOwnerApplication completes identity/otp for the cascade
// and has its owner apply that exact acknowledgement, so the settlement
// sweep counts a real owner application rather than a fixture row.
func proveReferenceOTPOwnerApplication(t *testing.T, ctx context.Context, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	worker, err := features.UserAnonymizationOTPCompletion()
	if err != nil {
		t.Fatal("otp worker is not composed with user anonymization", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeOTPApplicationAbsent) || got != (kernel.AppliedUserAnonymizeOTP{}) {
		t.Fatal("an otp owner application was recorded before the acknowledgement", err)
	}
	if _, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("the otp owner applied, or refused for another reason, before its consumer completed", err)
	}
	completed, err := worker.Complete(ctx, scope)
	if err != nil || completed.State != otppg.OTPAnonymizationApplied {
		t.Fatal("the otp consumer did not complete", completed.State, err)
	}
	record := completed.Acknowledgement.Record()
	if record.EvidenceKeyVersion != referenceOTPCompletionKeyVersion {
		t.Fatal("the otp acknowledgement used another evidence key", record.EvidenceKeyVersion)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact otp acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated otp owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("otp application status did not return the original owner application", err)
	}
}

// TestReferencePostgresUserAnonymizationOTPOrigins anonymizes a user who
// signed in through an anonymous phone OTP send: the send's challenge has no
// subject, and only its delivery origin names the user. The OTP completion
// erases that challenge and the origin, and readiness requires the origin
// erasure step once the origins are installed.
func TestReferencePostgresUserAnonymizationOTPOrigins(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phoneOTP: "browser",
		mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true,
		anonymizeOTPCompletion: true, anonymizeOTPOrigins: true,
		anonymizeOTPOriginExport: &referenceOTPOriginEmailExportFixture{},
	}, true)
}

// proveReferenceOTPOriginErasure runs the OTP completion for the admitted
// cascade and proves the user's origin-linked anonymous challenges are
// revoked or terminal, anonymized and no longer linked to the user.
func proveReferenceOTPOriginErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, result identity.CommandResult) {
	t.Helper()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	db := f.pool.Raw()
	var linked []string
	rows, err := db.Query(ctx, `SELECT o.challenge_id FROM otp_store.user_anonymize_delivery_origins o JOIN otp_store.challenges c USING(tenant_id,challenge_id)
 WHERE o.tenant_id=$1 AND o.user_id=$2 AND c.subject_id='' AND c.anonymized_at IS NULL ORDER BY 1`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		t.Fatal("the composed graph installed no delivery origins", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		linked = append(linked, id)
	}
	rows.Close()
	if rows.Err() != nil || len(linked) == 0 {
		// Read-only diagnosis: the latest send's journal state, its challenge,
		// its delivery intent, and every origin row with its user.
		var diagnosis string
		if err := db.QueryRow(ctx, `WITH s AS (SELECT command_id,state FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.otp.send' ORDER BY created_at DESC LIMIT 1)
 SELECT pg_catalog.concat_ws(' | ',
  'send='||coalesce((SELECT state FROM s),'none'),
  'challenge='||coalesce((SELECT pg_catalog.string_agg(c.subject_id||':'||c.state||':anon='||(c.anonymized_at IS NOT NULL)::text,',') FROM otp_store.challenges c WHERE c.tenant_id=$1 AND c.issue_command_id=(SELECT command_id FROM s)),'none'),
  'intents='||(SELECT count(*) FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=(SELECT command_id FROM s))::text,
  'origins='||(SELECT count(*) FROM otp_store.user_anonymize_delivery_origins)::text,
  'origin_users='||coalesce((SELECT pg_catalog.string_agg(o.user_id||(CASE WHEN o.user_id=$2 THEN '(target)' ELSE '' END),',') FROM otp_store.user_anonymize_delivery_origins o),'none'),
  'target_phone='||coalesce((SELECT pg_catalog.string_agg(i.canonical_value||':verified='||i.verified::text,',') FROM identity.identifiers i WHERE i.tenant_id=$1 AND i.user_id=$2 AND i.kind='phone'),'none'))`,
			string(scope.TenantID), string(scope.UserID)).Scan(&diagnosis); err != nil {
			t.Fatal("diagnosis query", err)
		}
		t.Fatal("the anonymous phone sign-in recorded no origin for the user", rows.Err(), diagnosis)
	}
	// The anonymous sign-in's real origin populates the projection, so the
	// MFA login widening upgrades it before the completion deletes that row.
	proveReferenceOTPOriginMFALoginUpgrade(t, ctx, f)
	worker, err := features.UserAnonymizationOTPCompletion()
	if err != nil {
		t.Fatal("otp worker is not composed with user anonymization", err)
	}
	// Readiness requires the installed origin erasure guard exactly.
	var body string
	if err := db.QueryRow(ctx, `SELECT prosrc FROM pg_catalog.pg_proc WHERE oid=pg_catalog.to_regprocedure('otp_store.guard_delivery_origin()')`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	replace := func(src string) {
		t.Helper()
		if _, err := db.Exec(ctx, `CREATE OR REPLACE FUNCTION otp_store.guard_delivery_origin() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$`+src+`$guard$`); err != nil {
			t.Fatal(err)
		}
	}
	replace(body + "-- altered\n")
	if out, err := worker.Complete(ctx, scope); !errors.Is(err, otppg.ErrUnavailable) || out.State != "" {
		t.Fatal("the OTP completion ran without the exact origin erasure guard", out.State, err)
	}
	replace(body)
	completed, err := worker.Complete(ctx, scope)
	if err != nil || completed.State != otppg.OTPAnonymizationApplied || completed.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the OTP completion did not erase the origin-linked challenges", completed.State, err)
	}
	var remaining, origins int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=ANY($3) AND (anonymized_at IS NULL OR state IN('issued','reserved'))),
 (SELECT count(*) FROM otp_store.user_anonymize_delivery_origins WHERE tenant_id=$1 AND user_id=$2)`, string(scope.TenantID), string(scope.UserID), linked).Scan(&remaining, &origins); err != nil || remaining != 0 || origins != 0 {
		t.Fatal("an origin-linked challenge or an origin naming the user survived", remaining, origins, err)
	}
	proveReferenceOTPOriginUpgrade(t, ctx, f, worker, scope, completed.Acknowledgement)
}

// proveReferenceOTPOriginUpgrade returns the populated database to its
// predecessor, the erasure history at v2 without delivery origins: it drops
// exactly the objects the origins namespace and erasure v3 add, restores the
// erasure guard and removes their ledger rows. The graph's own migration
// apply then installs the origins namespace and v3 forward-only, keeps every
// OTP row, and readiness accepts the result.
func proveReferenceOTPOriginUpgrade(t *testing.T, ctx context.Context, f liveStores, worker *reference.UserAnonymizationOTPCompletionWorker, scope kernel.UserAnonymizeCascadeScope, ack identity.LifecycleAcknowledgementV1) {
	t.Helper()
	if len(f.otpOriginModules) == 0 {
		t.Fatal("the origin upgrade needs the graph's migration modules")
	}
	db := f.pool.Raw()
	const quoted = `"otp_store"`
	originClause := "\n   OR NOT (EXISTS(SELECT 1 FROM " + quoted + ".user_anonymize_erasures e WHERE e.tenant_id=NEW.tenant_id AND e.subject_id=NEW.subject_id)\n    OR EXISTS(SELECT 1 FROM " + quoted + ".user_anonymize_delivery_origins o JOIN " + quoted + ".user_anonymize_erasures e ON (e.tenant_id,e.subject_id)=(o.tenant_id,o.user_id)\n     WHERE NEW.subject_id='' AND o.tenant_id=NEW.tenant_id AND o.challenge_id=NEW.challenge_id)) THEN\n"
	subjectClause := "\n   OR NOT EXISTS(SELECT 1 FROM " + quoted + ".user_anonymize_erasures e WHERE e.tenant_id=NEW.tenant_id AND e.subject_id=NEW.subject_id) THEN\n"
	var guard string
	if err := db.QueryRow(ctx, `SELECT prosrc FROM pg_catalog.pg_proc WHERE oid=pg_catalog.to_regprocedure('otp_store.guard_challenge()')`).Scan(&guard); err != nil || strings.Count(guard, originClause) != 1 {
		t.Fatal("the installed challenge guard is not the origin erasure's", err)
	}
	snapshot := func() string {
		t.Helper()
		var rows string
		if err := db.QueryRow(ctx, `SELECT (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.tenant_id,c.challenge_id)::text,'[]') FROM otp_store.challenges c)
 ||(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY e.tenant_id,e.cascade_id)::text,'[]') FROM otp_store.user_anonymize_erasures e)
 ||(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.tenant_id,a.cascade_id)::text,'[]') FROM otp_store.user_anonymize_acknowledgements a)`).Scan(&rows); err != nil {
			t.Fatal("snapshot populated OTP rows", err)
		}
		return rows
	}
	before := snapshot()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, statement := range []string{
		`DROP TABLE otp_store.user_anonymize_delivery_origins`,
		`DROP FUNCTION otp_store.guard_delivery_origin()`,
		`CREATE OR REPLACE FUNCTION otp_store.guard_challenge() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$` + strings.Replace(guard, originClause, subjectClause, 1) + `$guard$`,
		`DELETE FROM public.golib_migrations_identity_otp_delivery_origins`,
		`DELETE FROM public.golib_migrations_identity_otp_user_anonymization_erasure WHERE version=3`,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatal("return the database to its erasure v2 predecessor", statement, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// The predecessor has no origins, so its erasure guards are ready as they
	// are; the composed graph requires the new steps before it applies them.
	if err := otppg.VerifyUserAnonymizeErasureSchema(ctx, db, "otp_store"); err != nil {
		t.Fatal("the erasure v2 predecessor was not ready without origins", err)
	}
	checked, err := f.otpOriginStores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/otp/postgres"}})
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility == reference.MigrationCompatible {
		t.Fatal("the predecessor did not require the origins namespace and erasure v3", err)
	}
	apply := applyRequest(t, ctx, f.otpOriginStores, f.otpOriginModules)
	apply.CommandID = "migration_command_0408"
	apply.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("otp-origins-upgrade"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.otpOriginStores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("the origins namespace and erasure v3 did not apply forward-only", err)
	}
	var originsVersions, erasureVersions string
	if err := db.QueryRow(ctx, `SELECT (SELECT array_agg(version ORDER BY version)::text FROM public.golib_migrations_identity_otp_delivery_origins),
 (SELECT array_agg(version ORDER BY version)::text FROM public.golib_migrations_identity_otp_user_anonymization_erasure)`).Scan(&originsVersions, &erasureVersions); err != nil || originsVersions != "{1,2,3,4}" || erasureVersions != "{1,2,3}" {
		t.Fatal("the upgrade did not record the origins namespace and erasure v3", originsVersions, erasureVersions, err)
	}
	if snapshot() != before {
		t.Fatal("the upgrade changed populated OTP rows")
	}
	// Ready afterwards: the worker verifies the schema and returns the
	// original acknowledgement.
	again, err := worker.Complete(ctx, scope)
	if err != nil || again.State != otppg.OTPAnonymizationApplied || again.Acknowledgement.Record().Digest != ack.Record().Digest {
		t.Fatal("the upgraded schema was not ready for the OTP completion", again.State, err)
	}
}

// proveReferenceOTPOriginMFALoginUpgrade returns a populated origins
// namespace to v1, with the original identity.otp.send-only check and an
// origin row, and lets the graph's own apply widen it forward-only: versions
// 2 to 4 swap the check without touching a row.
func proveReferenceOTPOriginMFALoginUpgrade(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	db := f.pool.Raw()
	var origins int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.user_anonymize_delivery_origins`).Scan(&origins); err != nil || origins == 0 {
		t.Fatal("the MFA login upgrade needs a populated origins table", origins, err)
	}
	rows := func() string {
		t.Helper()
		var out string
		if err := db.QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY o.tenant_id,o.command_id)::text,'[]') FROM otp_store.user_anonymize_delivery_origins o`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := rows()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, statement := range []string{
		`ALTER TABLE otp_store.user_anonymize_delivery_origins DROP CONSTRAINT otp_delivery_origin_purpose`,
		`ALTER TABLE otp_store.user_anonymize_delivery_origins ADD CONSTRAINT user_anonymize_delivery_origins_command_purpose_check CHECK(command_purpose='identity.otp.send')`,
		`DELETE FROM public.golib_migrations_identity_otp_delivery_origins WHERE version>1`,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatal("return the origins namespace to v1", statement, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	checked, err := f.otpOriginStores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/otp/postgres"}})
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility == reference.MigrationCompatible {
		t.Fatal("origins at v1 did not require the MFA login widening", err)
	}
	apply := applyRequest(t, ctx, f.otpOriginStores, f.otpOriginModules)
	apply.CommandID = "migration_command_0409"
	apply.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("otp-origins-mfa-login-upgrade"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.otpOriginStores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("the MFA login widening did not apply forward-only", err)
	}
	var versions string
	var admitted bool
	if err := db.QueryRow(ctx, `SELECT (SELECT array_agg(version ORDER BY version)::text FROM public.golib_migrations_identity_otp_delivery_origins),
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='otp_store.user_anonymize_delivery_origins'::regclass AND conname='otp_delivery_origin_purpose' AND convalidated)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='otp_store.user_anonymize_delivery_origins'::regclass AND conname IN('user_anonymize_delivery_origins_command_purpose_check','otp_delivery_origin_purpose_next'))`).Scan(&versions, &admitted); err != nil || versions != "{1,2,3,4}" || !admitted {
		t.Fatal("the widening did not swap the purpose check", versions, admitted, err)
	}
	if rows() != before {
		t.Fatal("the widening changed origin rows")
	}
}

// referenceAnonymizationTargetPhone is the verified phone the anonymization
// target receives; no other journey user holds it.
const referenceAnonymizationTargetPhone = "+12025550177"

// seedReferenceAnonymousPhoneOrigin gives the still-active anonymization
// target a verified phone in the current number profile, then sends it one
// genuine anonymous phone OTP sign-in code over HTTPS. The native send records the delivery
// origin naming the target on a challenge without a subject.
func seedReferenceAnonymousPhoneOrigin(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string, target identity.UserID) {
	t.Helper()
	db := f.pool.Raw()
	profile := phone.CurrentNumberProfile()
	tag, err := db.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version,verified_at,normalization_profile,normalization_version)
 VALUES($1,$2,'anonymization-target-phone','phone',$3::text,$3::text,true,true,1,2,1,pg_catalog.clock_timestamp(),$4::text,$5::bigint)`, otpTenant, string(target), referenceAnonymizationTargetPhone, profile.ID, int64(profile.Version))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed the target's verified phone", err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
		t.Fatal("reset test-owned delivery budget", err)
	}
	call := func(path string, body any, cookies []*http.Cookie, key string) (*http.Response, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("anonymous phone OTP request", err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if closed := response.Body.Close(); err != nil || closed != nil || len(wire) > 16384 {
			t.Fatal("anonymous phone OTP response bounds or cleanup")
		}
		return response, wire
	}
	r, wire := call("/v1/session/preauth-issue", map[string]any{"method": "phone-otp", "identifier": referenceAnonymizationTargetPhone, "remember": false}, nil, "")
	var flow struct {
		Issued bool   `json:"issued"`
		FlowID string `json:"flowID"`
	}
	if r.StatusCode != 200 || json.Unmarshal(wire, &flow) != nil || !flow.Issued || len(r.Cookies()) != 2 {
		t.Fatal("anonymous phone OTP initiation for the target failed", r.StatusCode)
	}
	r, wire = call("/v1/phone/send-signin", map[string]any{"flowID": flow.FlowID, "number": referenceAnonymizationTargetPhone}, r.Cookies(), "anonymization-target-phone-send")
	var sent struct {
		Accepted      bool   `json:"accepted"`
		CommitOutcome string `json:"commitOutcome"`
	}
	if r.StatusCode != 202 || json.Unmarshal(wire, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" {
		t.Fatal("anonymous phone OTP send to the target was not committed", r.StatusCode, string(wire))
	}
}
