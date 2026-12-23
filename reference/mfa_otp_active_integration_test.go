//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

const finnishMFAOTPActiveCodePrefix = "MFA-toiminnon vahvistuskoodi: "

func TestReferencePostgresOTPAuthenticatedActionProof(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true}, true)
}

func TestReferencePostgresOTPAuthenticatedActionStoredLocale(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true,
		mfaOTPActiveCase: "stored-locale", localePreferences: true,
	}, true)
}

func configureReferenceMFAOTPActiveStoredLocale(c *reference.StoreConfiguration) {
	c.MFAOTPEnrollment.ActiveStepUp.UseStoredLocale = true
	c.MFAOTPEnrollment.LocaleChain = []string{"en", "fi"}
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{
		ID: c.MFAOTPEnrollment.TemplateID, Version: uint64(c.MFAOTPEnrollment.TemplateVersion), Channel: delivery.ChannelEmail,
		Locale: "fi", Subject: "Vahvista MFA-toiminto", Body: finnishMFAOTPActiveCodePrefix + "{{.code}}",
		ContentType: "text/plain", MaxRenderedBytes: 128,
		RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}},
	})
}

type mfaOTPActiveLocaleSender struct{ delivery.Sender }

func (s mfaOTPActiveLocaleSender) Send(ctx context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
	if strings.HasPrefix(attempt.Body, finnishMFAOTPActiveCodePrefix) &&
		(attempt.Channel != delivery.ChannelEmail || attempt.Recipient != "registered@example.invalid" || attempt.Subject != "Vahvista MFA-toiminto") {
		return delivery.DeliveryResult{}, delivery.ErrInvalidInput
	}
	return s.Sender.Send(ctx, attempt)
}

func checkActiveOTPPreferenceWriterUnchanged(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, bearer string, csrf session.CSRFToken) {
	t.Helper()
	preferences, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: auth.NewBearerCredential(bearer), CSRF: csrf})
	if err != nil {
		t.Fatal("existing preference handle could not be bound", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	_, err = preferences.SetPreference(ctx, i18n.PreferenceCommand{
		Key: i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}, CommandID: id,
		ExpectedVersion: 1, ConsentNoticeVersion: localePreferenceNotice, Locale: "en",
	})
	if !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("the read-only MFA selection changed existing preference-write admission", err)
	}
}

func countReferenceActiveOTPSessions(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) int {
	t.Helper()
	var count int
	table := pgx.Identifier{f.config.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()
	err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&count)
	if err != nil {
		t.Fatal("read independent OTP session cardinality", err)
	}
	return count
}

func TestReferencePostgresOTPAuthenticatedFactorRename(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPManage: true}, true)
}

func TestReferencePostgresOTPFactorRenameCommitRecovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPManage: true, completionCommitFault: true}, true)
}

func TestReferencePostgresOTPActiveAttemptBudget(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPActiveCase: "budget"}, true)
}
func TestReferencePostgresOTPActiveChallengeExpiresAfterLock(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPActiveCase: "challenge-expiry"}, true)
}
func TestReferencePostgresOTPActiveObservationIsNotRenewed(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPActiveCase: "observation-expiry", completionCommitFault: true}, true)
}

func configureReferenceMFAOTPActive(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{216}, ed25519.SeedSize))
	defer clear(key)
	signing, err := mfapg.NewFactorVerificationSigningKey("reference-otp-factor-proof", key)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposeStepUp, Alphabet: "0123456789", Length: 6, TTL: time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 3, Attempts: 3, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	c.MFAOTPEnrollment.ActiveStepUp = &reference.MFAOTPActiveStepUpConfiguration{Native: mfapg.OTPActiveStepUpConfig{AllowedOrigins: []string{origin}, AttemptKeyVersion: 7, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{"reference-otp-factor-proof": key.Public().(ed25519.PublicKey)}, Issuer: origin, Environment: "reference", Audience: "reference-mfa-factor-update", TTL: time.Minute}, Policy: policy}
}

func proveReferenceMFAOTPActive(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, bearer, csrfWire, origin string, factor mfa.FactorID, user identity.UserID, messages <-chan string, previous mfa.OTPAuthenticatedStepUp, replacement func(mfa.FactorUpdateRequest)) string {
	t.Helper()
	if f.mfaOTPDisable {
		if owner, err := features.MFAOTPDisable(); err != nil || owner == nil {
			t.Fatal("OTP disable is not composed through the public reference backend", err)
		}
	}
	service, err := features.MFAOTPActiveStepUp()
	if err != nil {
		t.Fatal("selected active OTP public handle unavailable", err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	localized := f.mfaOTPActiveCase == "stored-locale"
	if localized {
		checkActiveOTPPreferenceWriterUnchanged(t, ctx, features, user, bearer, csrf)
		before := countReferenceActiveOTPSessions(t, ctx, f, user)
		defer func() {
			if countReferenceActiveOTPSessions(t, ctx, f, user) != before {
				t.Fatal("localized active OTP issued another session")
			}
		}()
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.mfa.otp-send", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	key, _ := identity.NewIdempotencyKey([]byte("reference-otp-active-send"))
	custody := mfa.OTPAuthenticatedStepUp{Session: auth.NewBearerCredential(bearer), CSRFToken: csrf, Purpose: "identity.mfa.factor-update"}
	if f.mfaOTPDisable {
		custody.Purpose = "identity.mfa.disable"
	}
	if strings.HasPrefix(f.mfaOTPActiveCase, "recovery-regeneration") && f.mfaOTPActiveCase != "recovery-regeneration-wrong-purpose" {
		custody.Purpose = "identity.mfa.recovery-regenerate"
	}
	r := mfa.OtpSendRequest{TenantID: otpTenant, FactorID: factor, Channel: delivery.ChannelEmail, Caller: caller, Origin: origin, Network: "127.0.0.1", IdempotencyKey: key, StepUp: &custody}
	// A synchronizer of no session is the step-up send owner's definite
	// denial, not the kernel's redacted retryable outage.
	wrongCustody := custody
	if wrongCustody.CSRFToken, err = session.NewCSRFToken(); err != nil {
		t.Fatal(err)
	}
	wrongSend := r
	wrongSend.StepUp = &wrongCustody
	wrongSend.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("active-otp-send-wrong-synchronizer"))
	if denied, err := service.OtpSend(ctx, wrongSend); err != (identity.ProofDeniedError{}) || denied.ChallengeID != "" {
		t.Fatal("wrong synchronizer step-up send was not a definite proof denial", err)
	}
	sent, err := service.OtpSend(ctx, r)
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted || sent.CommandID == "" || sent.DeliveryState != delivery.StateQueued {
		if sent.CommandID != "" {
			command, _ := base64.RawURLEncoding.DecodeString(string(sent.CommandID))
			var state string
			var started, output bool
			if readErr := f.pool.Raw().QueryRow(ctx, `SELECT state,preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, command).Scan(&state, &started, &output); readErr == nil {
				t.Logf("active send journal state=%s generation_started=%t output_retained=%t", state, started, output)
			}
		}
		t.Fatalf("real OTP session could not queue active factor challenge: error=%v outcome=%v command_present=%t", err, sent.Outcome, sent.CommandID != "")
	}
	repeat, err := service.OtpSend(ctx, r)
	if err != nil || repeat.Outcome != identity.CommitOutcomeCommitted || repeat.CommandID != sent.CommandID {
		t.Fatal("active send keyed retry changed original issuance", err)
	}
	// Journeys that send again afterwards (rename's second login) need the
	// budget this proof spends.
	if f.mfaOTPActiveCase == "" && f.config.MFAOTPEnrollment.ActiveStepUp.FactorManagement == nil {
		proveReferenceMFAStepUpResendLimited(t, ctx, f, service, r)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("active OTP actual delivery worker", err)
	}
	var raw string
	select {
	case raw = <-messages:
	case <-ctx.Done():
		t.Fatal("active OTP delivery not captured")
	}
	if localized {
		var found bool
		raw, found = strings.CutPrefix(raw, finnishMFAOTPActiveCodePrefix)
		if !found || len(raw) != 6 {
			t.Fatal("active OTP email did not use the saved Finnish template")
		}
		if next, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || next.Claimed {
			t.Fatal("active OTP retry queued a second delivery", err)
		}
	}
	wrong := "000000"
	if raw == wrong {
		wrong = "000001"
	}
	code, err := proofauth.NewOneTimeCode(wrong)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	caller.Request.Action = "identity.mfa.otp-verify"
	custody.SendCommandID = sent.CommandID
	check := mfa.OtpVerifyRequest{TenantID: otpTenant, CommandID: command, FactorID: factor, Code: code, Caller: caller, Origin: origin, Network: "127.0.0.1", StepUp: &custody}
	valid := check
	valid.Code, err = proofauth.NewOneTimeCode(raw)
	if err != nil {
		t.Fatal(err)
	}
	switch f.mfaOTPActiveCase {
	case "budget":
		proveOTPActiveBudget(t, ctx, f, service, valid, wrong)
		return ""
	case "challenge-expiry":
		proveOTPActiveLockExpiry(t, ctx, f, service, valid)
		return ""
	case "observation-expiry":
		proveOTPActiveObservationExpiry(t, ctx, f, features, service, valid)
		return ""
	}
	if f.mfaOTPActiveCase != "material-witness" {
		proveOTPActiveCustodyDenials(t, ctx, f, service, valid, previous)
		if out, err := service.OtpVerify(ctx, check); err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.StepUpProof.Bindings().Proof.ID != "" {
			t.Fatal("wrong delivered code created factor action proof", err)
		}
	}
	check.CommandID, _ = identity.NewCommandID()
	check.Code, err = proofauth.NewOneTimeCode(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.OtpVerify(ctx, check)
	proof := out.StepUpProof.Bindings()
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || proof.Proof.ID != proofauth.ProofID(check.CommandID) || proof.Proof.Method != "otp" || proof.Proof.Purpose != custody.Purpose || proof.SessionID == "" || proof.SessionVersion == 0 {
		command, _ := base64.RawURLEncoding.DecodeString(string(check.CommandID))
		var state string
		var started, output bool
		if e := f.pool.Raw().QueryRow(ctx, `SELECT state,preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, command).Scan(&state, &started, &output); e == nil {
			t.Logf("active verify journal state=%s generation_started=%t output_retained=%t", state, started, output)
		}
		t.Fatal("actual delivered OTP did not produce action-bound factor evidence", err)
	}
	source, err := mfapg.NewOTPFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := source.Reauthentication(ctx, proof.Proof.ID)
	frame, frameErr := stored.SigningBytes()
	defer clear(frame)
	keys := f.config.MFAOTPEnrollment.ActiveStepUp.Native.VerificationKeys
	if err != nil || frameErr != nil || stored.Proof != proof || stored.CredentialID != string(factor) || !ed25519.Verify(keys[stored.KeyID], frame, stored.Signature) {
		t.Fatal("OTP proof did not retain original independent signature/source", err)
	}
	if replay, err := service.OtpVerify(ctx, check); err == nil && replay.Outcome != identity.CommitOutcomeCommitted || replay.StepUpProof.Bindings().Proof.ID != "" {
		t.Fatal("OTP verification retry changed outcome or redelivered proof", err)
	}
	check.CommandID, _ = identity.NewCommandID()
	if replay, err := service.OtpVerify(ctx, check); err == nil || replay.Outcome == identity.CommitOutcomeCommitted || replay.StepUpProof.Bindings().Proof.ID != "" {
		t.Fatal("consumed active OTP authorized another proof")
	}
	if f.mfaOTPActiveCase == "disposed-recovery" {
		proveReferenceDisposedOTPVerifyRecovery(t, ctx, f, features, service, proof.Proof.ID, factor, user, caller)
		return ""
	}
	if f.mfaOTPDisable {
		proveReferenceOTPDisable(t, ctx, f, features, bearer, csrf, origin, factor, user, proof)
		return ""
	}
	if strings.HasPrefix(f.mfaOTPActiveCase, "recovery-regeneration") {
		proveReferenceOTPRecoveryRegeneration(t, ctx, f, features, bearer, csrf, origin, user, proof, previous)
		return ""
	}
	if f.config.MFAOTPEnrollment.ActiveStepUp.FactorManagement != nil {
		token, err := session.ParseToken(bearer)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		management, err := features.MFAOTPFactorManagement()
		if err != nil {
			t.Fatal("selected OTP management unavailable", err)
		}
		listing, err := features.MFAListing()
		if err != nil {
			t.Fatal(err)
		}
		caller.Request.Action = "identity.mfa.list"
		before, err := listing.List(ctx, mfa.ListRequest{TenantID: otpTenant, Credential: credential, CorrelationID: "otp-rename-before"})
		if err != nil {
			t.Fatal("pre-rename safe inventory", err)
		}
		var version uint64
		for _, item := range before.Factors {
			if item.ID == factor {
				version = item.Version
			}
		}
		if version == 0 {
			t.Fatal("confirmed OTP missing from inventory")
		}
		caller.Request.Action = "identity.mfa.factor-update"
		key, _ := identity.NewIdempotencyKey([]byte("reference-otp-factor-rename"))
		request := mfa.FactorUpdateRequest{TenantID: otpTenant, FactorID: factor, Action: mfa.Rename, Name: "mail factor <work>", ExpectedVersion: version, FactorProof: proof.Proof, Session: auth.NewBearerCredential(bearer), CSRFToken: csrf, Caller: caller, Origin: origin, Network: "127.0.0.1", IdempotencyKey: key}
		if replacement != nil {
			replacement(request)
			return ""
		}
		if f.mfaOTPRemoval {
			request.Action, request.Name = mfa.Remove, ""
			proveOTPRemovalRecoveryDenials(t, ctx, f, management, request)
		}
		proveOTPFactorRenameDenials(t, ctx, f, management, request)
		proveOTPFactorRenameRollback(t, ctx, f, management, request)
		if f.completionFault != nil {
			f.completionFault.armed.Store(true)
		}
		var updated mfa.FactorUpdateResult
		if f.mfaOTPRemovalRace {
			updated, request.IdempotencyKey = proveOTPRemovalCompetingCommands(t, ctx, management, request)
		} else {
			updated, err = management.FactorUpdate(ctx, request)
		}
		if f.completionFault != nil {
			if err == nil || updated.Outcome != identity.CommitOutcomeUnknown || updated.CommandID == "" || updated.Factor.ID != "" || !f.completionFault.hit.Load() {
				t.Fatal("lost OTP rename acknowledgement lost uncertainty or disclosed metadata", updated.Outcome, err)
			}
		} else if err != nil || updated.Outcome != identity.CommitOutcomeCommitted || updated.Factor.ID != factor || updated.Factor.Method != "otp" || updated.Factor.Label != request.Name || updated.Factor.Version != version+1 {
			t.Fatal("OTP factor rename did not commit", err)
		}
		request.CommandID = updated.CommandID
		query := identity.RecoveryQuery{TenantID: otpTenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.factor-update", CommandID: updated.CommandID}
		if recovered, e := management.RecoverFactorUpdate(ctx, query, caller); e != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Factor.ID != "" {
			t.Fatal("OTP rename recovery did not conserve original metadata-only outcome", e)
		}
		if replay, e := management.FactorUpdate(ctx, request); e != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.CommandID != updated.CommandID || replay.Factor.ID != "" {
			t.Fatal("OTP rename retry repeated mutation or disclosed metadata", e)
		}
		sessions, err := features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential}); err == nil && got.Authenticated {
			t.Fatal("factor rename retained old source session")
		}
		if f.mfaOTPRemoval {
			proveOTPRemovalState(t, ctx, f, factor, user, updated.CommandID)
			before := otpManagementState(t, ctx, f)
			fresh := request
			fresh.CommandID = ""
			fresh.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("otp-removed-factor-fresh-command"))
			if out, e := management.FactorUpdate(ctx, fresh); e == nil || out.Outcome == identity.CommitOutcomeCommitted || out.Factor.ID != "" || otpManagementState(t, ctx, f) != before {
				t.Fatal("fresh command reused removed-factor custody or changed protected state", e)
			}
		}
		return request.Name
	}
	return ""
}

// proveReferenceMFAStepUpResendLimited sends the step-up code again with a
// fresh key inside the resend interval, while the user's MFA send budget
// still has room: a definite refusal with the remaining wait, the same on a
// same-key retry, and no second delivery queued. Once the budget is spent the
// counter refuses first.
func proveReferenceMFAStepUpResendLimited(t *testing.T, ctx context.Context, f liveStores, service mfa.OTPCompletionService, r mfa.OtpSendRequest) {
	t.Helper()
	var intents int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents`).Scan(&intents); err != nil {
		t.Fatal(err)
	}
	resend := r
	resend.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("reference-otp-active-resend"))
	for range 2 {
		limited, err := service.OtpSend(ctx, resend)
		wait, ok := errors.AsType[otp.SendLimitedError](err)
		if !ok || wait.RetryAfter < time.Second || wait.RetryAfter > profileResendInterval(t, f) || limited.Outcome != identity.CommitOutcomeNotCommitted || limited.ChallengeID != "" {
			t.Fatalf("step-up resend inside the interval not a typed wait %T %v", err, err)
		}
	}
	// That attempt spent the last of the user's MFA send budget: another
	// fresh key is refused at the counter, before the send family, as a
	// definite denial.
	exhausted := r
	exhausted.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("reference-otp-active-resend-exhausted"))
	if denied, err := service.OtpSend(ctx, exhausted); !errors.As(err, new(identity.ForbiddenError)) || denied.ChallengeID != "" {
		t.Fatalf("budget-exhausted step-up resend was not a definite denial %T %v", err, err)
	}
	var after int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents`).Scan(&after); err != nil || after != intents {
		t.Fatal("a refused step-up resend queued a delivery", intents, after, err)
	}
}
