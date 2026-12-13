//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresPhonePasswordTOTPTrustedDeviceIssuance(t *testing.T) {
	for _, test := range []struct {
		name                                          string
		selected, requested, lostCommit, lateRollback bool
	}{
		{name: "selected-and-requested", selected: true, requested: true},
		{name: "selected-without-request", selected: true},
		{name: "ordinary-phone-totp"},
		{name: "unselected-trust-request", requested: true},
		{name: "lost-commit-acknowledgement", selected: true, requested: true, lostCommit: true},
		{name: "late-device-commit-rollback", selected: true, requested: true, lateRollback: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := &referencePhoneTrustedDeviceIssuanceFixture{selected: test.selected, trustRequested: test.requested, lateRollback: test.lateRollback}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, phoneEnrollment: true, phonePassword: true,
				phoneTOTP: true, phoneTOTPOnly: true, mfaEnrollment: true,
				completionCommitFault: test.lostCommit, phoneTrustedDeviceIssuance: fixture,
			}, true)
			if !fixture.completed {
				t.Fatal("real phone/password/TOTP did not exercise selected device issuance")
			}
		})
	}
}

type referencePhoneTrustedDeviceIssuanceFixture struct {
	selected, trustRequested, lateRollback, completed bool
	configuration                                     reference.PasswordTOTPTrustedDeviceConfiguration
}

// The common graph fixture owns selecting this policy; constructing it grants
// neither a primary-authentication proof nor permission to issue a device.
func (f *referencePhoneTrustedDeviceIssuanceFixture) configure(t *testing.T) {
	t.Helper()
	key, err := session.NewTrustedDeviceLookupKey(1, bytes.Repeat([]byte{0xd9}, 32))
	if err != nil {
		t.Fatal("phone trusted-device deployment policy unavailable", err)
	}
	f.configuration = reference.PasswordTOTPTrustedDeviceConfiguration{
		Deployment: "reference-phone-totp-trusted-device", LookupKey: key,
		Lifetime: 30 * 24 * time.Hour, RotateAfter: 24 * time.Hour,
	}
}

func proveReferencePhoneTrustedDeviceIssuance(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, origin string, factor mfa.FactorID, secret []byte, fixture *referencePhoneTrustedDeviceIssuanceFixture) {
	t.Helper()
	completion, err := features.PhoneTOTP()
	if err != nil {
		t.Fatal("selected phone TOTP owner unavailable", err)
	}
	if owner, err := features.PhoneTrustedDeviceUse(); err == nil || owner != nil {
		t.Fatal("phone device issuance implicitly selected remembered-device use")
	}
	var sessionsBefore int
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions`).Scan(&sessionsBefore); err != nil {
		t.Fatal(err)
	}
	// This helper performs only the genuine identifier-bound browser/password
	// primary. No device-use operation is invoked and no device is supplied.
	primary := referencePhoneDeviceUsePrimary(t, ctx, stores, features, origin, session.Token{})
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	code, err := proofauth.NewOneTimeCode(passwordMFAFixtureCode(secret, time.Now().UTC().Add(30*time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	caller := primary.Caller.Clone()
	caller.Request.Action = "identity.mfa.totp-verify"
	request := mfa.TotpVerifyRequest{
		TenantID: primary.TenantID, CommandID: command,
		ChallengeID: mfa.ChallengeID(primary.ContinuationID), FactorID: factor,
		Proof: primary.Proof, Code: code, PreAuthID: primary.PreAuthID, Cookie: primary.Cookie,
		Caller: caller, Origin: primary.Origin, Callback: primary.Callback,
		Network: primary.Network, Device: "phone-totp-device-issuance", TrustDevice: fixture.trustRequested,
	}
	type completionState struct {
		sessions, attempts, uses int
		step                     int64
		completed                bool
	}
	readState := func() completionState {
		t.Helper()
		var state completionState
		err := stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),c.attempts_remaining,p.uses,f.last_step,c.state=3 FROM identity_mfa.continuations c JOIN public.capability_identity_one_use p ON p.tenant_id=c.tenant_id AND p.capability_id=c.continuation_id JOIN identity_mfa.totp_factors f ON f.tenant_id=c.tenant_id AND f.factor_id=$3 WHERE c.tenant_id=$1 AND c.continuation_id=$2`, otpTenant, string(request.ChallengeID), string(factor)).Scan(&state.sessions, &state.attempts, &state.uses, &state.step, &state.completed)
		if err != nil {
			t.Fatal("original phone continuation/factor state unavailable", err)
		}
		return state
	}
	before := readState()
	if before.sessions != sessionsBefore || before.attempts != 3 || before.uses != 0 || before.completed || fixture.deviceCount(t, ctx, stores) != 0 {
		t.Fatal("phone primary issued a session/device or lost the original unused continuation")
	}
	var assertOriginalRollback func()
	if fixture.lateRollback {
		request, assertOriginalRollback = fixture.proveLateRollback(t, ctx, stores, features, completion, request, secret)
		caller = request.Caller.Clone()
		if readState() != before || fixture.deviceCount(t, ctx, stores) != 0 {
			t.Fatal("late rollback recovery changed the original phone factor/session state")
		}
	}
	if fixture.trustRequested && !fixture.selected {
		denied, denyErr := completion.TotpVerify(ctx, request)
		requireReferencePhoneDeviceIssuanceRedacted(t, denied)
		if denyErr == nil || readState() != before || fixture.deviceCount(t, ctx, stores) != 0 {
			t.Fatal("unselected trust request changed the original phone factor/session state")
		}
		request.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		request.TrustDevice = false
	}
	if stores.completionFault != nil {
		stores.completionFault.armed.Store(true)
	}
	result, err := completion.TotpVerify(ctx, request)
	if stores.completionFault != nil {
		stores.completionFault.armed.Store(false)
		requireReferencePhoneDeviceIssuanceRedacted(t, result)
		if err == nil || result.Outcome != identity.CommitOutcomeUnknown || !stores.completionFault.hit.Load() {
			t.Fatal("phone issuance did not preserve the actual lost-COMMIT outcome")
		}
	} else if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Session.Token == (session.Token{}) || result.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("real phone/password/TOTP completion did not issue the final session", err)
	}
	after := readState()
	if after.sessions != before.sessions+1 || after.attempts != before.attempts-1 || after.uses != 1 || after.step <= before.step || !after.completed {
		t.Fatal("phone completion did not atomically advance the original child/factor and exactly one session")
	}
	wantDevice := fixture.selected && request.TrustDevice
	var issuedSession session.SessionSpec
	if stores.completionFault == nil {
		sessions, err := features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, result.Session.Token)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !observed.Authenticated {
			t.Fatal("issued phone session is not authenticated", err)
		}
		issuedSession, err = observed.Session.Bindings()
		mfaBinding, mfaErr := observed.Session.MFAAuthentication().Bindings()
		if err != nil || mfaErr != nil || issuedSession.TenantID != otpTenant || issuedSession.Remember.Choice() != session.BrowserSession || mfaBinding.CommandID != request.CommandID || mfaBinding.ContinuationID != identity.CommandID(request.ChallengeID) || mfaBinding.FactorID != string(factor) || mfaBinding.Method != "totp" {
			t.Fatal("phone session changed original browser policy or completed factor provenance")
		}
		if (result.TrustedDevice != (mfa.TrustedDeviceCredential{})) != wantDevice {
			t.Fatal("phone device custody did not require both host selection and request opt-in")
		}
	}
	wantDevices := 0
	if wantDevice {
		wantDevices = 1
	}
	if fixture.deviceCount(t, ctx, stores) != wantDevices {
		t.Fatal("phone completion persisted an unrequested device or lost its requested device")
	}
	var originalDevice [32]byte
	if wantDevice {
		originalDevice = fixture.assertIssued(t, ctx, stores, request, issuedSession, result)
	}
	retry, err := completion.TotpVerify(ctx, request)
	requireReferencePhoneDeviceIssuanceRedacted(t, retry)
	if err != nil || retry.Outcome != identity.CommitOutcomeCommitted || !retry.Session.Replayed {
		t.Fatal("phone device issuance retry lost its original committed result", err)
	}
	query := identity.RecoveryQuery{TenantID: otpTenant, CommandID: request.CommandID, AnonymousFlowID: string(request.PreAuthID), ActorID: "AAAAAAAAAAAAAAAAAAAAAw", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.totp-verify"}
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(request.PreAuthID)}
	recovered, err := completion.RecoverTotpVerify(ctx, query, caller)
	requireReferencePhoneDeviceIssuanceRedacted(t, recovered)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Session.Replayed {
		t.Fatal("phone device issuance recovery lost the original committed result", err)
	}
	if readState() != after || fixture.deviceCount(t, ctx, stores) != wantDevices {
		t.Fatal("phone issuance retry/recovery repeated its original durable effects")
	}
	if wantDevice && fixture.assertIssued(t, ctx, stores, request, issuedSession, mfa.TotpVerifyResult{}) != originalDevice {
		t.Fatal("phone issuance retry/recovery replaced or renewed the original device")
	}
	if assertOriginalRollback != nil {
		assertOriginalRollback()
	}
	fixture.completed = true
}

func (f *referencePhoneTrustedDeviceIssuanceFixture) proveLateRollback(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, completion mfa.TOTPCompletionService, request mfa.TotpVerifyRequest, secret []byte) (mfa.TotpVerifyRequest, func()) {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(request.CommandID))
	if err != nil || !f.selected || !request.TrustDevice {
		t.Fatal("late device rollback requires the genuine opted-in phone completion")
	}
	before := referencePhoneDeviceIssuanceProtectedState(t, ctx, stores, request)
	var install string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT format($1::text,$2::text,$3::text)`, `
CREATE SEQUENCE public.reference_phone_device_rollback_reached;
CREATE FUNCTION public.reference_phone_device_commit_failure() RETURNS trigger LANGUAGE plpgsql AS $body$
BEGIN
 PERFORM nextval('public.reference_phone_device_rollback_reached');
 RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='reference_phone_device_commit_failure',
 MESSAGE='reference disposable-fixture device commit failure';
END
$body$;
CREATE CONSTRAINT TRIGGER reference_phone_device_commit_failure
 AFTER INSERT ON identity_mfa.trusted_devices DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.tenant_id=%L AND NEW.issuing_command_id=decode(%L,'hex'))
 EXECUTE FUNCTION public.reference_phone_device_commit_failure();`, string(request.TenantID), hex.EncodeToString(command)).Scan(&install); err != nil {
		t.Fatal("prepare the disposable deferred device constraint", err)
	}
	if _, err := stores.pool.Raw().Exec(ctx, install); err != nil {
		t.Fatal("install the disposable deferred device constraint", err)
	}
	cleaned := false
	cleanup := func() error {
		if cleaned {
			return nil
		}
		bounded, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		_, err := stores.pool.Raw().Exec(bounded, `DROP TRIGGER IF EXISTS reference_phone_device_commit_failure ON identity_mfa.trusted_devices; DROP FUNCTION IF EXISTS public.reference_phone_device_commit_failure(); DROP SEQUENCE IF EXISTS public.reference_phone_device_rollback_reached`)
		cleaned = err == nil
		return err
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Error("remove the disposable deferred device constraint", err)
		}
	}()
	failed, err := completion.TotpVerify(ctx, request)
	requireReferencePhoneDeviceIssuanceRedacted(t, failed)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID != request.CommandID || failed.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("late phone device COMMIT failure did not retain the original unknown outcome", err)
	}
	var reached bool
	var visits int64
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT is_called,last_value FROM public.reference_phone_device_rollback_reached`).Scan(&reached, &visits); err != nil || !reached || visits != 1 {
		t.Fatal("phone device insertion never reached the deferred COMMIT constraint", err)
	}
	if referencePhoneDeviceIssuanceProtectedState(t, ctx, stores, request) != before || f.deviceCount(t, ctx, stores) != 0 {
		t.Fatal("late phone device failure retained partial factor, continuation, capability or session effects")
	}
	if err := cleanup(); err != nil {
		t.Fatal("release the disposable deferred device constraint before recovery", err)
	}
	query := identity.RecoveryQuery{TenantID: request.TenantID, CommandID: request.CommandID, AnonymousFlowID: string(request.PreAuthID), ActorID: "AAAAAAAAAAAAAAAAAAAAAw", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.totp-verify"}
	caller := request.Caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(request.PreAuthID)}
	recovered, recoveryErr := completion.RecoverTotpVerify(ctx, query, caller)
	requireReferencePhoneDeviceIssuanceRedacted(t, recovered)
	if recovered.Outcome == identity.CommitOutcomeInProgress {
		lease := stores.config.PasswordSignin.Native.Coordinator.LeaseDuration
		if recoveryErr != nil || recovered.Session.RetryAfter <= 0 || recovered.Session.RetryAfter > lease {
			t.Fatal("late phone device recovery lost its bounded original journal lease", recoveryErr)
		}
		timer := time.NewTimer(recovered.Session.RetryAfter + 20*time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal("original phone device completion lease did not expire")
		}
		recovered, recoveryErr = completion.RecoverTotpVerify(ctx, query, caller)
		requireReferencePhoneDeviceIssuanceRedacted(t, recovered)
	}
	var unavailable identity.UnavailableError
	if recovered.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(recoveryErr, &unavailable) || referencePhoneDeviceIssuanceProtectedState(t, ctx, stores, request) != before || f.deviceCount(t, ctx, stores) != 0 {
		t.Fatal("original phone device recovery did not prove rollback without changing protected effects", recoveryErr)
	}
	replayed, replayErr := completion.TotpVerify(ctx, request)
	requireReferencePhoneDeviceIssuanceRedacted(t, replayed)
	if replayed.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(replayErr, &unavailable) || referencePhoneDeviceIssuanceProtectedState(t, ctx, stores, request) != before {
		t.Fatal("replay replaced the original rolled-back phone device completion", replayErr)
	}
	var released bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT state='released' AND uses=0 AND command_id=$3 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$2`, request.TenantID, string(request.ChallengeID), string(request.CommandID)).Scan(&released); err != nil || !released {
		t.Fatal("original phone capability did not retain terminal unused release", err)
	}
	originalChallenge := string(request.ChallengeID)
	terminalRows := func() [32]byte {
		t.Helper()
		var records string
		err := stores.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(c),to_jsonb(p),to_jsonb(j))::text
 FROM identity_mfa.continuations c
 JOIN public.capability_identity_one_use p ON p.tenant_id=c.tenant_id AND p.capability_id=c.continuation_id
 JOIN identity.commands j ON j.tenant_id=c.tenant_id AND j.command_id=$3 AND j.purpose='identity.mfa.totp-verify'
 WHERE c.tenant_id=$1 AND c.continuation_id=$2`, query.TenantID, originalChallenge, command).Scan(&records)
		if err != nil {
			t.Fatal("observe original phone rollback terminal rows", err)
		}
		return sha256.Sum256([]byte(records))
	}
	originalTerminal := terminalRows()
	assertOriginal := func() {
		t.Helper()
		out, err := completion.RecoverTotpVerify(ctx, query, caller)
		requireReferencePhoneDeviceIssuanceRedacted(t, out)
		if out.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(err, &unavailable) || terminalRows() != originalTerminal {
			t.Fatal("new phone primary replaced original rollback history or terminal rows", err)
		}
	}
	// The pinned capability participant terminal-releases this proof; its
	// ReserveCapability accepts only issued evidence, never released evidence.
	request.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	refused, refusalErr := completion.TotpVerify(ctx, request)
	requireReferencePhoneDeviceIssuanceRedacted(t, refused)
	var conflict identity.ConflictError
	if !errors.As(refusalErr, &conflict) || refused.Outcome != identity.CommitOutcomeNotCommitted || referencePhoneDeviceIssuanceProtectedState(t, ctx, stores, request) != before || f.deviceCount(t, ctx, stores) != 0 {
		t.Fatal("new command reused terminal-released phone evidence or changed protected effects", refusalErr)
	}
	assertOriginal()
	primary := referencePhoneDeviceUsePrimary(t, ctx, stores, features, request.Origin, session.Token{})
	if primary.ContinuationID == mfa.ContinuationID(originalChallenge) || string(primary.PreAuthID) == query.AnonymousFlowID {
		t.Fatal("phone retry did not obtain a genuinely new browser/password primary")
	}
	request.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request.ChallengeID, request.Proof = mfa.ChallengeID(primary.ContinuationID), primary.Proof
	request.PreAuthID, request.Cookie = primary.PreAuthID, primary.Cookie
	request.Caller = primary.Caller.Clone()
	request.Caller.Request.Action = "identity.mfa.totp-verify"
	request.Origin, request.Callback, request.Network = primary.Origin, primary.Callback, primary.Network
	request.Code, err = proofauth.NewOneTimeCode(passwordMFAFixtureCode(secret, time.Now().UTC().Add(30*time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	return request, assertOriginal
}

func referencePhoneDeviceIssuanceProtectedState(t *testing.T, ctx context.Context, stores liveStores, request mfa.TotpVerifyRequest) [32]byte {
	t.Helper()
	var protected string
	// Capability reservation metadata is durably owned before Work; recovery
	// releases that reservation. Its signed identity and one-use budget, unlike
	// the reservation state, must survive rollback and recovery unchanged.
	err := stores.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'continuation',to_jsonb(c),'factor',to_jsonb(f),
 'capability',jsonb_build_array(p.tenant_id,p.purpose,p.capability_id,p.uses,p.max_uses,
 p.proof_fingerprint,p.replay_key_version,p.replay_digest,p.expires_at,p.subject_id,
 p.signed_issued_at,p.signed_not_before,p.signing_key_id,p.payload_digest),
 'sessions',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.session_id),'[]') FROM session_store.sessions s WHERE s.tenant_id=c.tenant_id),
 'issuances',(SELECT coalesce(jsonb_agg(to_jsonb(i) ORDER BY i.command_id,i.purpose),'[]') FROM session_store.session_issuances i WHERE i.tenant_id=c.tenant_id))::text
 FROM identity_mfa.continuations c
 JOIN public.capability_identity_one_use p ON p.tenant_id=c.tenant_id AND p.capability_id=c.continuation_id
 JOIN identity_mfa.totp_factors f ON f.tenant_id=c.tenant_id AND f.factor_id=$3
 WHERE c.tenant_id=$1 AND c.continuation_id=$2`, request.TenantID, string(request.ChallengeID), string(request.FactorID)).Scan(&protected)
	if err != nil {
		t.Fatal("observe original phone device completion protected state", err)
	}
	return sha256.Sum256([]byte(protected))
}

func requireReferencePhoneDeviceIssuanceRedacted(t *testing.T, result mfa.TotpVerifyResult) {
	t.Helper()
	if result.Session.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) || result.TrustedDevice != (mfa.TrustedDeviceCredential{}) {
		t.Fatal("phone completion failure/replay/recovery disclosed session, CSRF or device custody")
	}
}

func (f *referencePhoneTrustedDeviceIssuanceFixture) deviceCount(t *testing.T, ctx context.Context, stores liveStores) int {
	t.Helper()
	var present bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.trusted_devices') IS NOT NULL`).Scan(&present); err != nil {
		t.Fatal(err)
	}
	if !present {
		return 0
	}
	var count int
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1`, otpTenant).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func (f *referencePhoneTrustedDeviceIssuanceFixture) assertIssued(t *testing.T, ctx context.Context, stores liveStores, request mfa.TotpVerifyRequest, issued session.SessionSpec, result mfa.TotpVerifyResult) [32]byte {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(request.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var user identity.UserID
	var deployment, sessionID, record string
	var issuedAt, expiresAt time.Time
	var digestVersion uint32
	var digest []byte
	var bound bool
	err = stores.pool.Raw().QueryRow(ctx, `SELECT d.user_id,d.deployment,d.session_id,d.issued_at,d.expires_at,d.digest_version,d.digest,
 d.state='active' AND d.version=1 AND d.factor_id=$3 AND d.continuation_id=$4
 AND d.issuing_purpose='identity.mfa.totp-verify' AND d.session_schema='session_store'
 AND d.user_id=s.user_id AND d.session_version=s.version AND d.family_id=s.family_id
 AND d.family_version=s.family_version AND d.session_digest_version=s.digest_version
 AND d.session_digest=s.digest AND d.session_authority=s.record->'Authority'
 AND c.origin_purpose='identity.phone.password-signin' AND c.source_preauth_id=$5
 AND c.user_id=d.user_id AND p.user_id=d.user_id
 AND d.continuation_scope_digest=c.scope_digest AND d.continuation_version+1=c.version
 AND d.primary_command_id=s.record->'MFA'->>'PrimaryCommandID'
 AND d.continuation_version=(s.record->'MFA'->>'ContinuationVersion')::numeric
 AND d.enrollment_version=p.enrollment_version AND d.factor_authority_version=a.version,
 row_to_json(d)::text
 FROM identity_mfa.trusted_devices d
 JOIN session_store.sessions s ON s.tenant_id=d.tenant_id AND s.session_id=d.session_id
 JOIN identity_mfa.continuations c ON c.tenant_id=d.tenant_id AND c.continuation_id=d.continuation_id
 JOIN identity_mfa.totp_factors p ON p.tenant_id=d.tenant_id AND p.factor_id=d.factor_id
 JOIN identity_mfa.factor_authorities a ON a.tenant_id=d.tenant_id AND a.user_id=d.user_id
 WHERE d.tenant_id=$1 AND d.issuing_command_id=$2`, otpTenant, command, string(request.FactorID), string(request.ChallengeID), string(request.PreAuthID)).Scan(&user, &deployment, &sessionID, &issuedAt, &expiresAt, &digestVersion, &digest, &bound, &record)
	if err != nil || !bound || deployment != f.configuration.Deployment || digestVersion != 1 || len(digest) != 32 || issuedAt.IsZero() || expiresAt.Sub(issuedAt) != f.configuration.Lifetime {
		t.Fatal("phone device lost its digest-only factor/tenant/continuation/session binding or bounded expiry", err)
	}
	if issued.SessionID != "" && (sessionID != issued.SessionID || user != issued.UserID) {
		t.Fatal("phone device belongs to a different account or final session")
	}
	if result.TrustedDevice != (mfa.TrustedDeviceCredential{}) {
		token, expiry, err := result.TrustedDevice.Bindings()
		if err != nil || !expiry.Equal(expiresAt) {
			t.Fatal("phone device delivery changed its original expiry")
		}
		lookup, err := token.DigestForTrustedDevice(f.configuration.LookupKey, session.TrustedDeviceLookupScope{Deployment: deployment, TenantID: otpTenant, UserID: user})
		if err != nil {
			t.Fatal(err)
		}
		version, expected := lookup.Bindings()
		wire, err := token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(wire)
		if err != nil || len(raw) != 32 {
			t.Fatal("phone device credential is not canonical random 32-byte custody")
		}
		defer clear(raw)
		unkeyed := sha256.Sum256(raw)
		sessionWire, err := result.Session.Token.Reveal()
		if err != nil || sessionWire == wire || version != digestVersion || !bytes.Equal(digest, expected[:]) || bytes.Equal(digest, raw) || bytes.Equal(digest, unkeyed[:]) || bytes.Contains([]byte(record), []byte(wire)) {
			t.Fatal("phone device reused session custody or persisted plaintext/unscoped credential material")
		}
	}
	return sha256.Sum256([]byte(record))
}
