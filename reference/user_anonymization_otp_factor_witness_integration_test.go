//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationNativeOTPFactorErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeOTPFactorErasure: true,
	}, true)
}

// The parent supplies an actual independently registered TOTP administrator.
// This consumer creates its own non-TOTP target; it does not reuse the existing
// anonymization fixture that enrolls a TOTP factor on every target.
func proveReferenceUserAnonymizationOTPFactorWitness(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceUserAnonymizationPolicy, client *http.Client, base, origin string, messages <-chan string, adminCookies []*http.Cookie, adminWire string, observeEnrollmentOutput bool, replacementWitness referenceNativeOTPReplacementOutputWitness, observeCompletionInput bool, observeConfirmationOutput bool, sendFixture ...*referenceOTPEnrollmentSendOutputFixture) {
	t.Helper()
	if c.MFAOTPEnrollment == nil || c.UserAnonymization == nil || policy == nil || client == nil || len(adminCookies) != 1 {
		t.Fatal("OTP factor witness requires selected native enrollment, anonymization and real administrator custody")
	}
	var sends *referenceOTPEnrollmentSendOutputFixture
	if len(sendFixture) != 0 {
		sends = sendFixture[0]
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, adminCookies, adminWire)
	adminCSRF, err := session.ParseCSRFToken(adminWire)
	if err != nil {
		t.Fatal(err)
	}
	admin := reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(adminCookies[0].Value), CSRF: adminCSRF}
	transport := *client
	transport.Jar = nil
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "otp-factor-erasure-target")
	if target.user == "" || target.user == actor.user || target.identifier == "" {
		t.Fatal("OTP factor witness requires a distinct genuinely registered target")
	}
	var outputOrigins []referenceNativeEnrollmentRecoveryOrigin
	var observe func(identity.RecoveryQuery, authorization.DecisionContext)
	if observeEnrollmentOutput {
		observe = func(query identity.RecoveryQuery, caller authorization.DecisionContext) {
			outputOrigins = append(outputOrigins, referenceNativeEnrollmentRecoveryOrigin{query: query, caller: caller.Clone(),
				original: mfa.EnableResult{CommandID: query.CommandID, Outcome: identity.CommitOutcomeCommitted}})
		}
	}
	factorFixture := f
	if sends != nil {
		factorFixture.config = c
	}
	var confirmationOriginal referenceOTPEnrollmentConfirmationOriginal
	var captureConfirmation func(identity.CommandID, string)
	if observeConfirmationOutput {
		captureConfirmation = func(original identity.CommandID, factor string) {
			confirmationOriginal = captureReferenceOTPEnrollmentConfirmationOriginal(t, ctx, f, otpTenant, target.user, original, factor)
		}
	}
	pendingID, activeID := prepareReferenceAnonymizationOTPFactorsWithConfirmation(t, ctx, factorFixture, features, workers, origin, messages, target, observe, captureConfirmation, sends)
	var activeOutput *referenceNativeMFAOTPActiveOutputOrigin
	if f.mfaOTPActiveCase == "anonymize-active-output" {
		fixture := f
		fixture.config = c
		original := prepareReferenceNativeMFAOTPActiveOutput(t, ctx, fixture, features, workers, target, mfa.FactorID(activeID), origin, messages)
		activeOutput = &original
	}
	var before referenceAnonymizationOTPFactors
	if !observeCompletionInput && sends == nil {
		before = observeReferenceAnonymizationOTPFactors(t, ctx, f.pool.Raw(), target.user)
		if len(before.factors) != 2 || before.activeFactors != 1 {
			t.Fatal("genuine target did not retain one pending and one confirmed OTP factor")
		}
		for _, factor := range before.factors {
			wantState := 1
			if factor.id == activeID {
				wantState = 2
			} else if factor.id != pendingID {
				t.Fatal("OTP factor witness contains an unrelated factor")
			}
			if factor.state != wantState || factor.recipientFields != 3 || !factor.labelEmpty || factor.activated != (wantState == 2) {
				t.Fatal("public enrollment/confirmation did not retain exact recipient and activation custody")
			}
		}
	}
	adminBefore := observeReferenceNativeTOTPFactorSnapshot(t, ctx, f.pool.Raw(), otpTenant, actor.user, false)
	if adminBefore.state != 2 || !adminBefore.secret || !adminBefore.replay || adminBefore.activeFactors != 1 {
		t.Fatal("the unrelated administrator must retain its genuine active TOTP factor")
	}
	policy.admin, policy.target = actor.user, target.user
	var completionInput referenceNativeMFAOTPInputOrigin
	if observeCompletionInput {
		otpFixture := f
		otpFixture.config = c
		completionInput = prepareReferenceNativeMFAOTPInputOrigin(t, ctx, otpFixture, features, workers, &transport, base, origin,
			"otp-factor-erasure-target@example.invalid", target.user, mfa.FactorID(activeID), messages)
	}
	var replacement referenceNativeOTPReplacementOrigin
	if replacementWitness != nil {
		otpFixture := f
		otpFixture.config = c
		replacement = prepareReferenceOTPReplacementOutputOrigin(t, ctx, otpFixture, features, workers, origin, messages, target, mfa.FactorID(activeID))
	}
	if observeEnrollmentOutput {
		if len(outputOrigins) != 2 || outputOrigins[0].query.RecordID != pendingID ||
			outputOrigins[1].query.RecordID != activeID || outputOrigins[1].query.UserID != target.user {
			t.Fatal("OTP enrollment output origins do not match the two genuine target factors")
		}
	}
	if observeConfirmationOutput || observeEnrollmentOutput || replacementWitness != nil || observeCompletionInput || sends != nil {
		tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold`, otpTenant, string(target.user))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("set current hold through disposable target fixture authority", err)
		}
	}
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	key, err := identity.NewIdempotencyKey([]byte("reference-otp-factor-erasure-admission"))
	if err != nil {
		t.Fatal(err)
	}
	request := reference.AdminUserAnonymizeKeyRequest{IdempotencyKey: key, TenantID: otpTenant,
		TargetID: target.user, Reason: "retention-expired", Password: secret, Network: "127.0.0.1", Device: "reference-otp-factor-erasure"}
	admitted, err := owner.RequestKeyed(ctx, request, admin)
	if err != nil || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.ActorID != identity.ActorID(actor.user) || admitted.Binding.UserID != target.user || admitted.UserAnonymize == nil {
		t.Fatal("real administrator could not admit the independent OTP target", err)
	}
	receipt := admitted.UserAnonymize
	if activeOutput != nil {
		proveReferenceNativeMFAOTPActiveOutputErasure(t, ctx, f, features, c, admitted, *activeOutput)
		return
	}
	if sends != nil {
		sends.prove(t, ctx, f, features, c, admitted)
		return
	}
	if observeConfirmationOutput {
		if confirmationOriginal.command == "" || confirmationOriginal.factor != activeID {
			t.Fatal("normal initial confirmation callback was not captured")
		}
		confirmationOriginal.proveOutputErasure(t, ctx, f, c, admitted)
		return
	}
	if observeCompletionInput {
		if !receipt.LegalHold || receipt.Status != identity.RevocationPending {
			t.Fatal("OTP completion input disposition needs the genuine held pending admission")
		}
		if f.recomposeMFAOTPInputCleanup != nil {
			proveReferenceMFAOTPInputPages(t, ctx, f, features, admitted, completionInput)
		} else {
			proveReferenceNativeMFAOTPInputErasure(t, ctx, f, features, c, admitted, completionInput)
		}
		return
	}
	if replacementWitness != nil {
		if !receipt.LegalHold || receipt.Status != identity.RevocationPending {
			t.Fatal("OTP replacement disposition needs the genuine held pending admission")
		}
		replacementWitness(t, ctx, f, c, admitted, replacement)
		return
	}
	if observeEnrollmentOutput {
		if !receipt.LegalHold || receipt.Status != identity.RevocationPending {
			t.Fatal("OTP enrollment disposition needs the genuine held pending admission")
		}
		proveReferenceNativeOTPEnrollmentOutputErasure(t, ctx, f, features, c, admitted, outputOrigins[1], outputOrigins[0])
		return
	}
	if receipt.LegalHold || receipt.Status != identity.RevocationPending {
		t.Fatal("OTP factor witness needs the actual released pending anonymization admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	admissionBefore := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	// Admission advances the native factor root independently of erasure. Take
	// the cleanup baseline from that actual fenced state, not the old login.
	admittedFactors := observeReferenceAnonymizationOTPFactors(t, ctx, f.pool.Raw(), target.user)
	if !reflect.DeepEqual(before.factors, admittedFactors.factors) || admittedFactors.activeFactors != before.activeFactors {
		t.Fatal("anonymization admission unexpectedly erased native OTP material")
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	tx := begin()
	page, err := mfapg.EraseUserAnonymizeOTPFactorPage(ctx, tx, scope, selection, mfapg.UserAnonymizeOTPFactorPage{Limit: 2})
	lastID := admittedFactors.factors[1].id
	wantPage := mfapg.UserAnonymizeOTPFactorPageResult{Examined: 2, Erased: 2, NextFactorID: lastID}
	if err != nil || page != wantPage {
		t.Fatal("actual admitted native OTP partition did not stage exactly both target factors", err)
	}
	want := admittedFactors
	want.factors = append([]referenceAnonymizationOTPFactor(nil), admittedFactors.factors...)
	want.activeFactors = 0
	want.authorityVersion++
	for i := range want.factors {
		want.factors[i].state, want.factors[i].recipientFields, want.factors[i].labelEmpty = 3, 0, true
		want.factors[i].rowVersion++
	}
	if !reflect.DeepEqual(observeReferenceAnonymizationOTPFactors(t, ctx, tx, target.user), want) || observeReferenceNativeTOTPFactorSnapshot(t, ctx, tx, otpTenant, actor.user, false) != adminBefore {
		t.Fatal("native OTP page changed retained history, unrelated TOTP custody or the wrong factor counts")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(observeReferenceAnonymizationOTPFactors(t, ctx, f.pool.Raw(), target.user), admittedFactors) {
		t.Fatal("OTP factor erasure escaped its caller-owned rollback")
	}
	tx = begin()
	page, err = mfapg.EraseUserAnonymizeOTPFactorPage(ctx, tx, scope, selection, mfapg.UserAnonymizeOTPFactorPage{Limit: 2})
	if err != nil || page != wantPage {
		t.Fatal("native OTP factor erasure could not repeat after rollback", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx = begin()
	page, err = mfapg.EraseUserAnonymizeOTPFactorPage(ctx, tx, scope, selection, mfapg.UserAnonymizeOTPFactorPage{Limit: 2})
	if err != nil || page != (mfapg.UserAnonymizeOTPFactorPageResult{Examined: 2, NextFactorID: lastID}) || !reflect.DeepEqual(observeReferenceAnonymizationOTPFactors(t, ctx, tx, target.user), want) {
		t.Fatal("native OTP replay rewrote recipient/history or advanced factor authority twice", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if observeReferenceNativeTOTPFactorSnapshot(t, ctx, f.pool.Raw(), otpTenant, actor.user, false) != adminBefore || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != admissionBefore {
		t.Fatal("OTP-only erasure changed another subject or acknowledged the pending MFA consumer")
	}
	request.Password = primitive.Secret{}
	recovered, err := owner.RequestKeyed(ctx, request, admin)
	if err != nil || !reflect.DeepEqual(recovered, admitted) {
		t.Fatal("OTP-only erasure rewrote the original keyed anonymization admission", err)
	}
}

func prepareReferenceAnonymizationOTPFactors(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, origin string, messages <-chan string, target organizationTestHuman, observe func(identity.RecoveryQuery, authorization.DecisionContext), sendFixture ...*referenceOTPEnrollmentSendOutputFixture) (string, string) {
	t.Helper()
	return prepareReferenceAnonymizationOTPFactorsWithConfirmation(t, ctx, f, features, workers, origin, messages, target, observe, nil, sendFixture...)
}

func prepareReferenceAnonymizationOTPFactorsWithConfirmation(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, origin string, messages <-chan string, target organizationTestHuman, observe func(identity.RecoveryQuery, authorization.DecisionContext), observeConfirmation func(identity.CommandID, string), sendFixture ...*referenceOTPEnrollmentSendOutputFixture) (string, string) {
	t.Helper()
	var totp int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&totp); err != nil || totp != 0 {
		t.Fatal("OTP witness target already has a TOTP enrollment", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("genuine target's original password session unavailable", err)
	}
	bindings, err := current.Session.Bindings()
	if err != nil || bindings.UserID != target.user {
		t.Fatal("genuine OTP target session changed owner", err)
	}
	csrf, err := session.ParseCSRFToken(target.csrf)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	enroller, err := features.MFAOTPEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := features.MFAOTPEnrollmentConfirmation()
	if err != nil {
		t.Fatal(err)
	}
	passwordSecret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer passwordSecret.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)},
		Action:  "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	enroll := func(keyText string) mfa.Enrollment {
		t.Helper()
		proof, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
			TenantID: otpTenant, Session: auth.NewBearerCredential(target.cookies[0].Value), Password: passwordSecret,
			Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.mfa.enable", Audience: "reference-mfa-enable"},
			Caller: caller, Network: "127.0.0.1", Device: "reference-otp-erasure-enrollment"}, CSRFToken: csrf})
		if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("real target password proof unavailable for OTP enrollment", err)
		}
		key, err := identity.NewIdempotencyKey([]byte(keyText))
		if err != nil {
			t.Fatal(err)
		}
		enableCaller := caller.Clone()
		enableCaller.Request.Action = "identity.mfa.enable"
		result, err := enroller.Enable(ctx, mfa.EnableRequest{TenantID: otpTenant, FactorPolicy: mfa.FactorPolicy{Method: "otp", RecoveryCodes: 10},
			PrimaryProof: bindings.Authentication.Proof, Reauthentication: proof.Proof, Session: auth.NewBearerCredential(target.cookies[0].Value),
			IdempotencyKey: key, Caller: enableCaller, Network: "127.0.0.1", CSRFToken: csrf,
			OTP: &mfa.OTPEnrollmentSelection{Channel: delivery.ChannelEmail, IdentifierID: target.identifier}})
		for _, code := range result.RecoveryMaterial.Codes {
			code.Destroy()
		}
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Enrollment.ID == "" || result.Enrollment.FactorMethod != "otp" {
			t.Fatal("real target pending OTP enrollment failed", err)
		}
		if observe != nil {
			observe(identity.RecoveryQuery{TenantID: otpTenant, UserID: target.user, ActorID: identity.ActorID(target.user),
				ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.enable", CommandID: result.CommandID,
				RecordID: string(result.Enrollment.ID)}, enableCaller)
		}
		return result.Enrollment
	}
	pending := enroll("reference-otp-erasure-pending")
	// The newer enrollment owns current factor authority. Confirm it without
	// renewing the earlier genuine pending sibling's now-historical admission.
	active := enroll("reference-otp-erasure-active")
	caller.Request.Action = "identity.mfa.otp-send"
	key, err := identity.NewIdempotencyKey([]byte("reference-otp-erasure-send"))
	if err != nil {
		t.Fatal(err)
	}
	custody := &mfa.OTPEnrollmentContext{Session: auth.NewBearerCredential(target.cookies[0].Value), CSRFToken: csrf}
	sendRequest := mfa.OtpSendRequest{TenantID: otpTenant, FactorID: mfa.FactorID(active.ID),
		Channel: delivery.ChannelEmail, Caller: caller, Origin: origin, Network: "127.0.0.1", IdempotencyKey: key, Enrollment: custody}
	sent, err := confirmation.OtpSend(ctx, sendRequest)
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted || sent.DeliveryState != delivery.StateQueued {
		t.Fatal("real target OTP confirmation delivery was not queued", err)
	}
	if len(sendFixture) != 0 && sendFixture[0] != nil {
		sendFixture[0].prepare(t, ctx, f, features, workers, messages, sendRequest, sent, target.user)
		return string(pending.ID), string(active.ID)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var raw string
	select {
	case raw = <-messages:
	case <-ctx.Done():
		t.Fatal("real target OTP confirmation code unavailable")
	}
	code, err := proofauth.NewOneTimeCode(raw)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.mfa.otp-verify"
	confirmed, err := confirmation.OtpVerify(ctx, mfa.OtpVerifyRequest{TenantID: otpTenant, CommandID: command,
		FactorID: mfa.FactorID(active.ID), Code: code, Caller: caller, Origin: origin, Network: "127.0.0.1", Enrollment: custody})
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || confirmed.Enrollment.ID != active.ID {
		t.Fatal("genuine delivered target OTP did not confirm the newer factor", err)
	}
	if observeConfirmation != nil {
		if confirmed.Session.Token != (session.Token{}) || confirmed.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("initial confirmation emitted login authority")
		}
		observeConfirmation(command, string(active.ID))
	}
	return string(pending.ID), string(active.ID)
}

type referenceAnonymizationOTPFactor struct {
	id, retainedDigest     string
	state, recipientFields int
	rowVersion             uint64
	labelEmpty, activated  bool
}

type referenceAnonymizationOTPFactors struct {
	factors          []referenceAnonymizationOTPFactor
	authorityVersion uint64
	activeFactors    int
}

func observeReferenceAnonymizationOTPFactors(t *testing.T, ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}, user identity.UserID) referenceAnonymizationOTPFactors {
	t.Helper()
	var result referenceAnonymizationOTPFactors
	var authority string
	if err := q.QueryRow(ctx, `SELECT version::text,active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&authority, &result.activeFactors); err != nil {
		t.Fatal("observe the genuine target's shared factor root", err)
	}
	var err error
	result.authorityVersion, err = strconv.ParseUint(authority, 10, 64)
	if err != nil || result.authorityVersion == 0 {
		t.Fatal("genuine target factor generation is malformed")
	}
	rows, err := q.Query(ctx, `SELECT f.factor_id,f.state,f.row_version::text,
 num_nonnulls(f.identifier_id,f.identifier_version,f.verification_version),f.label='',
 num_nonnulls(f.confirmed_at,f.activation_command_id,f.activation_before_version,f.activation_authority_before)=4,
 encode(sha256(convert_to(jsonb_build_object(
 'factor',to_jsonb(f)-ARRAY['state','row_version','identifier_id','identifier_version','verification_version','label'],
 'enrollment',(SELECT to_jsonb(c) FROM identity.commands c WHERE c.tenant_id=f.tenant_id AND c.purpose=f.created_purpose AND c.command_id=f.created_command_id),
 'activation',(SELECT to_jsonb(c) FROM identity.commands c WHERE c.tenant_id=f.tenant_id AND c.purpose=f.activation_purpose AND c.command_id=f.activation_command_id),
 'reference',(SELECT to_jsonb(r) FROM identity_mfa.factor_references r WHERE r.tenant_id=f.tenant_id AND r.user_id=f.user_id AND r.factor_id=f.factor_id),
 'recovery',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.set_id) FROM identity_mfa.recovery_sets r WHERE r.tenant_id=f.tenant_id AND r.user_id=f.user_id AND r.factor_id=f.factor_id)
 )::text,'UTF8')),'hex')
 FROM identity_mfa.otp_factors f WHERE f.tenant_id=$1 AND f.user_id=$2 ORDER BY f.factor_id LIMIT 3`, otpTenant, string(user))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var factor referenceAnonymizationOTPFactor
		var version string
		if err := rows.Scan(&factor.id, &factor.state, &version, &factor.recipientFields, &factor.labelEmpty, &factor.activated, &factor.retainedDigest); err != nil {
			t.Fatal(err)
		}
		factor.rowVersion, err = strconv.ParseUint(version, 10, 64)
		if err != nil || factor.rowVersion == 0 || len(factor.retainedDigest) != 64 || len(result.factors) >= 2 {
			t.Fatal("genuine target OTP cohort is malformed or exceeds its finite fixture")
		}
		result.factors = append(result.factors, factor)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}
