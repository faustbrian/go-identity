//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresNativeMFAOTPNonissuedInputRetirement(t *testing.T) {
	w := &referenceMFAOTPNonissuedFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeMFAOTPInput: true,
		mfaDirectOriginAttribution: &referenceMFADirectOriginAttributionFixture{}, mfaOTPNonissuedInput: w,
	}, true)
	if w.original.CommandID == "" || w.retirements != 1 {
		t.Fatal("genuine nonissued original retirement was not observed")
	}
}

type referenceMFAOTPNonissuedContextKey struct{}
type referenceMFAOTPNonissuedFixture struct {
	original     identity.RecoveryQuery
	caller       authorization.DecisionContext
	user         identity.UserID
	continuation string
	request      map[string]any
	cookies      []*http.Cookie
	client       *http.Client
	base, origin string
	retirements  int
}

// Every priming command is a real wrong-code request against a genuine native
// continuation. None is claimed to be a pre-generation disposal candidate.
// Only the final fresh command with the correct delivered code may qualify.
func (w *referenceMFAOTPNonissuedFixture) prepare(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin, address string, user identity.UserID, factor mfa.FactorID, messages <-chan string, committed referenceNativeMFAOTPInputOrigin) {
	t.Helper()
	if w.original.CommandID != "" {
		t.Fatal("nonissued producer must run once")
	}
	policy, err := f.config.PasswordSignin.OTP.Counters.CommandCounters.Policy.Admit("identity.mfa.otp-verify")
	if err != nil || policy.Profile.Limit != 5 {
		t.Fatal("fixture requires its actual unchanged five-attempt policy", err)
	}
	// Ordinary enrollment and login share tenant/account/network counters.
	// Use the original genuine charge's exact bounded snapshots, not a guessed
	// initial count or a write to the risk owner. Only capability scope differs.
	committedRaw, err := base64.RawURLEncoding.Strict().DecodeString(string(committed.query.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var used *int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(value)::bigint FROM risk_store.counter_snapshots WHERE command_id=$1 AND dimension IN('tenant','subject','canonical_network')`, committedRaw).Scan(&used); err != nil || used == nil || *used < 1 || *used > int64(policy.Profile.Limit) {
		t.Fatal("original native counter snapshot cannot establish remaining bounded budget", err)
	}
	var batches []int
	for remaining := int(policy.Profile.Limit) - int(*used); remaining > 0; {
		count := min(3, remaining)
		batches = append(batches, count)
		remaining -= count
	}
	batches = append(batches, 0)
	previousExhausted := false
	for index, wrongCount := range batches {
		profile, _, err := f.config.MFAOTPEnrollment.Policy.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		if previousExhausted {
			waitReferenceNonissuedOTPLockout(t, ctx, f, user, address)
		}
		var lastSent time.Time
		if err := f.pool.Raw().QueryRow(ctx, `SELECT max(sent_at[cardinality(sent_at)]) FROM otp_store.send_families WHERE tenant_id=$1`, otpTenant).Scan(&lastSent); err != nil {
			t.Fatal(err)
		}
		timer := time.NewTimer(max(0, time.Until(lastSent.Add(profile.ResendInterval))))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("native resend window exceeded fixture budget")
		}
		timer.Stop()
		response, data := w.invoke(t, ctx, client, base, origin, "/v1/session/preauth-issue", map[string]any{"method": "password"}, "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
			t.Fatal("genuine nonissued browser flow was not issued")
		}
		cookies := response.Cookies()
		response, data = w.invoke(t, ctx, client, base, origin, "/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": address, "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, "", cookies)
		var primary passwordhttp.SigninResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &primary) != nil || !primary.ChallengeRequired || primary.SignedIn || response.Header.Get("X-MFA-Token") == "" {
			t.Fatal("genuine primary did not issue only an MFA continuation")
		}
		proof := response.Header.Get("X-MFA-Token")
		response, data = w.invoke(t, ctx, client, base, origin, "/v1/mfa/otp-send", map[string]any{"preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "factorID": factor, "channel": "email", "token": proof, "callbackURL": origin + "/reset"}, "nonissued-native-send-"+string(rune('a'+index)), cookies)
		var sent mfahttp.OTPSendResponse
		if response.StatusCode != http.StatusAccepted || json.Unmarshal(data, &sent) != nil || !sent.Accepted {
			t.Fatal("legitimate send budget prevented pre-generation verification cohort", response.StatusCode)
		}
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal(err)
		}
		var code string
		select {
		case code = <-messages:
		case <-ctx.Done():
			t.Fatal("native delivery did not supply synthetic OTP")
		}
		wrong := "000000"
		if code == wrong {
			wrong = "000001"
		}
		for attempt := 0; attempt < max(1, wrongCount); attempt++ {
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			submission := wrong
			if wrongCount == 0 {
				submission = code
			}
			body := map[string]any{"commandID": command, "preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "token": proof, "code": submission, "callbackURL": origin + "/reset", "trustDevice": false}
			response, data = w.invoke(t, ctx, client, base, origin, "/v1/mfa/otp-verify", body, "", cookies)
			var denied mfahttp.OTPVerifyResponse
			if (response.StatusCode != http.StatusForbidden && response.StatusCode != http.StatusConflict) || json.Unmarshal(data, &denied) != nil || denied.SignedIn || denied.CommitOutcome != "not_committed" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
				t.Fatal("native counter/factor attempt did not retain a credential-free denial", response.StatusCode)
			}
			if wrongCount != 0 {
				continue
			}
			query := identity.RecoveryQuery{CommandID: command, TenantID: otpTenant, AnonymousFlowID: string(flow.FlowID), ActorID: identity.ActorID(f.config.HTTPMFA.ActorID), ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.otp-verify"}
			caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(f.config.HTTPMFA.PolicyRevision), Request: authorization.Request{Tenant: authorization.TenantID(otpTenant), Subject: authorization.Subject{Kind: query.ActorKind, ID: authorization.SubjectID(query.ActorID)}, Action: authorization.Action(query.OperationID), Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow.FlowID)}}}
			if caller.Validate() != nil {
				t.Fatal("original anonymous recovery binding is malformed")
			}
			w.original, w.caller, w.user, w.continuation = query, caller, user, string(primary.ChallengeID)
			w.request, w.cookies, w.client, w.base, w.origin = body, cookies, client, base, origin
			w.observe(t, ctx, f, false)
			w.recover(t, ctx, features)
		}
		previousExhausted = wrongCount == int(profile.Attempts)
	}
}

// Match only the two actual native keys for this disposable subject/destination.
// This mirrors otp/postgres/lockout.go's stable read key, not an allowance,
// credential, replacement owner or mutated lockout. Never print these digests.
func waitReferenceNonissuedOTPLockout(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, address string) {
	t.Helper()
	key := f.config.OTP.Store.LockoutKey
	if key == ([32]byte{}) {
		t.Fatal("native lockout read key is unavailable")
	}
	derive := func(kind, channel, value string) []byte {
		data := []byte("identity-otp-shared-lockout-v1\x00")
		for _, field := range []string{otpTenant, kind, channel, value} {
			data = binary.BigEndian.AppendUint16(data, uint16(len(field)))
			data = append(data, field...)
		}
		defer clear(data)
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write(data)
		return mac.Sum(nil)
	}
	subject, destination := derive("subject", "", string(user)), derive("destination", "email", address)
	defer clear(subject)
	defer clear(destination)
	read := func() (int, int, *time.Time, time.Time) {
		t.Helper()
		var count, active int
		var until *time.Time
		var now time.Time
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)::integer,count(*) FILTER(WHERE blocked_until>clock_timestamp())::integer,
 max(blocked_until),clock_timestamp() FROM otp_store.lockouts WHERE tenant_id=$1
 AND ((kind='subject' AND scope_digest=$2) OR (kind='destination' AND scope_digest=$3))`,
			otpTenant, subject, destination).Scan(&count, &active, &until, &now); err != nil {
			t.Fatal("read exact selected native lockout", err)
		}
		return count, active, until, now
	}
	count, active, until, now := read()
	if count != 2 || active != 2 || until == nil || !until.After(now) {
		t.Fatalf("expected native exhaustion block absent: rows=%d active=%d", count, active)
	}
	_, checks, err := f.config.MFAOTPEnrollment.Policy.Bindings()
	if err != nil || until.Sub(now) > checks.LockoutAfter {
		t.Fatal("native lockout is outside original configured bound", err)
	}
	t.Logf("selected native lockout rows=%d active=%d original_expiry=%s", count, active, until.UTC().Format(time.RFC3339Nano))
	timer := time.NewTimer(until.Sub(now))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original native lockout expiry exceeded fixture deadline")
	}
	afterCount, afterActive, afterUntil, _ := read()
	if afterCount != count || afterActive != 0 || afterUntil == nil || !afterUntil.Equal(*until) {
		t.Fatal("original native lockout expiry changed or remains active")
	}
	t.Logf("selected native lockout rows=%d active=%d original_expiry=%s", afterCount, afterActive, afterUntil.UTC().Format(time.RFC3339Nano))
}

func (*referenceMFAOTPNonissuedFixture) invoke(t *testing.T, ctx context.Context, client *http.Client, base, origin, path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
	t.Helper()
	wire, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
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
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	closed := response.Body.Close()
	if err != nil || closed != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("bounded nonissued OTP response failed")
	}
	return response, data
}

func (w *referenceMFAOTPNonissuedFixture) observe(t *testing.T, ctx context.Context, f liveStores, disposed bool) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(w.original.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var subject string
	var terminal, notStarted, wrapped, marked bool
	var charges, issuances, uses, remaining int
	var digest string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT c.mfa_direct_origin_subject_id,c.state='aborted' AND c.terminal_class='denied',
 c.preparation_profile=4 AND c.command_plan IS NOT NULL AND c.preparation_started_generation IS NULL
 AND c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,
 c.preparation_declaration<>c.command_plan,
 to_jsonb(c)->>'mfa_otp_nonissued_input_erased_cascade_id' IS NOT NULL AND to_jsonb(c)->>'mfa_otp_nonissued_input_erased_generation' IS NOT NULL,
 (SELECT count(*) FROM risk_store.counter_charges x WHERE x.tenant_id=c.tenant_id AND x.command_id=c.command_id AND NOT x.allowed),
 (SELECT count(*) FROM session_store.session_issuances x WHERE x.tenant_id=c.tenant_id AND x.command_id=c.command_id),
 (SELECT x.uses FROM public.capability_identity_one_use x WHERE x.tenant_id=c.tenant_id AND x.capability_id=$4),
 (SELECT x.attempts_remaining FROM identity_mfa.continuations x WHERE x.tenant_id=c.tenant_id AND x.continuation_id=$4),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(c)-ARRAY['preparation_declaration','mfa_otp_nonissued_input_erased_cascade_id','mfa_otp_nonissued_input_erased_generation'],to_jsonb(k),
 (SELECT jsonb_agg(to_jsonb(x)) FROM risk_store.counter_charges x WHERE x.tenant_id=c.tenant_id AND x.command_id=c.command_id))::text,'UTF8')),'hex')
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.purpose=$2 AND c.command_id=$3`, otpTenant, w.original.OperationID, raw, w.continuation).Scan(&subject, &terminal, &notStarted, &wrapped, &marked, &charges, &issuances, &uses, &remaining, &digest); err != nil {
		t.Fatal("native producer did not retain the exact pre-generation denied original", err)
	}
	if subject != string(w.user) || !terminal || !notStarted || wrapped == disposed || marked != disposed || charges != 1 || issuances != 0 || uses != 0 || remaining != 3 || len(digest) != 64 {
		t.Fatal("counter denial was not exact nonissued pre-generation custody", terminal, notStarted, charges, issuances, uses, remaining)
	}
	return digest
}

func (w *referenceMFAOTPNonissuedFixture) recover(t *testing.T, ctx context.Context, features reference.FeatureSet) {
	t.Helper()
	owner, err := features.PasswordOTP()
	if err != nil {
		t.Fatal(err)
	}
	got, err := owner.RecoverOtpVerify(ctx, w.original, w.caller)
	want := mfa.OtpVerifyResult{Outcome: identity.CommitOutcomeNotCommitted, Session: session.IssueResult{CommandID: w.original.CommandID, CommitOutcome: identity.CommitOutcomeNotCommitted}}
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(got, want) {
		t.Fatal("public original recovery lost its exact credential-free earlier denial", err)
	}
}

func (w *referenceMFAOTPNonissuedFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult) {
	t.Helper()
	if w.original.CommandID == "" || admitted.UserAnonymize == nil || admitted.Binding.UserID != w.user || !admitted.UserAnonymize.LegalHold {
		t.Fatal("genuine denied original and original held admission are required")
	}
	before := w.observe(t, ctx, f, false)
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_otp_nonissued_input_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeMFAOTPNonissuedInputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: w.user, CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	selection := kernel.UserAnonymizeMFAOTPInputSelection{Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	stage := func(tx pgx.Tx, want kernel.UserAnonymizeMFAOTPInputStatus) {
		t.Helper()
		result, err := owner.StageMFAOTPNonissuedInputRetirement(ctx, tx, scope, w.original.CommandID, selection)
		if err != nil || result.Status != want {
			t.Fatal("actual selected native retirement", result.Status, err)
		}
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stage(tx, kernel.UserAnonymizeMFAOTPInputHeld)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if w.observe(t, ctx, f, false) != before {
		t.Fatal("held native retirement changed original custody")
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, otpTenant, string(w.user)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release original disposable fixture hold", err)
	}
	for _, commit := range []bool{false, true, true} {
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stage(tx, kernel.UserAnonymizeMFAOTPInputStaged)
		if commit {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
		if w.observe(t, ctx, f, commit) != before {
			t.Fatal("retirement changed original denial/claim/charge attribution")
		}
		w.recover(t, ctx, features)
		response, data := w.invoke(t, ctx, w.client, w.base, w.origin, "/v1/mfa/otp-verify", w.request, "", w.cookies)
		var replay mfahttp.OTPVerifyResponse
		if response.StatusCode != http.StatusForbidden || json.Unmarshal(data, &replay) != nil || replay.SignedIn || replay.CommitOutcome != "not_committed" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("same public command replay did not preserve denial without credentials")
		}
		if w.observe(t, ctx, f, commit) != before {
			t.Fatal("same command replay charged or issued again")
		}
	}
	w.retirements++
	clear(w.request)
	w.cookies = nil
}
