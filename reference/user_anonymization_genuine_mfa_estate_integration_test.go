//go:build integration

package reference_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

// This tests genuine estate construction and held admission only. It neither
// selects a completion substitute nor claims historical workflow qualification.
func TestReferencePostgresUserAnonymizationGenuineMFAEstate(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
		anonymizePasswordMFAPrimaries: true,
		passwordTOTPTrustedDevice:     &referencePasswordTOTPTrustedDeviceFixture{},
		anonymizeGenuineMFAEstate:     &referenceGenuineMFAEstateFixture{},
	}, true)
}

// Ordinary native enrollment admits no already-active factor. Therefore this
// supported one-subject profile creates pending OTP BEFORE active TOTP, rather
// than pretending two methods can both be activated by those constructors.
// Proof/regeneration, password continuations and device issuance remain their
// existing real producers. No factor generations, counts or journals are edited.
type referenceGenuineMFAEstateFixture struct {
	pendingOTP          identity.RecoveryQuery
	pendingOTPCaller    authorization.DecisionContext
	totpEnrollment      referenceNativeEnrollmentRecoveryOrigin
	proof               referenceNativeTOTPProofOrigin
	regeneration        referenceNativeRecoveryRegenerationOrigin
	pendingContinuation identity.CommandID
	target              identity.UserID
	before              referenceGenuineMFAEstateSnapshot
	// Root may attach the actual public completion workflow here when its
	// supplier is complete. Nil proves only construction plus genuine admission.
	complete func(*testing.T, context.Context, liveStores, reference.FeatureSet, reference.WorkerSet, reference.StoreConfiguration, identity.CommandResult, *referenceGenuineMFAEstateFixture)
}

func (w *referenceGenuineMFAEstateFixture) preparePendingOTP(t *testing.T, ctx context.Context, features reference.FeatureSet, human organizationTestHuman, password string) {
	t.Helper()
	if w == nil || w.target != "" {
		t.Fatal("genuine estate must be constructed once before target TOTP enrollment")
	}
	// Reuse the existing production-primary constructor and exact mfa.enable
	// proof binding, changing only the native method's typed enrollment selection.
	request := prepareReferenceNativeTOTPEnrollmentRequest(t, ctx, features, human, password)
	request.FactorPolicy = mfa.FactorPolicy{Method: "otp", RecoveryCodes: 10}
	request.OTP = &mfa.OTPEnrollmentSelection{Channel: delivery.ChannelEmail, IdentifierID: human.identifier}
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-genuine-estate-pending-otp"))
	if err != nil {
		t.Fatal(err)
	}
	enroller, err := features.MFAOTPEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	result, err := enroller.Enable(ctx, request)
	for _, code := range result.RecoveryMaterial.Codes {
		code.Destroy()
	}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Enrollment.FactorMethod != "otp" || result.Enrollment.ID == "" {
		t.Fatal("actual native OTP owner did not create pending target custody", err)
	}
	w.target = human.user
	w.pendingOTP = identity.RecoveryQuery{CommandID: result.CommandID, TenantID: otpTenant, UserID: human.user,
		ActorID: identity.ActorID(human.user), ActorKind: request.Caller.Request.Subject.Kind, OperationID: "identity.mfa.enable", RecordID: string(result.Enrollment.ID)}
	w.pendingOTPCaller = request.Caller.Clone()
}

func (w *referenceGenuineMFAEstateFixture) freeze(t *testing.T, ctx context.Context, f liveStores, target organizationTestHuman,
	enrollment referenceNativeEnrollmentRecoveryOrigin, proof referenceNativeTOTPProofOrigin, regeneration referenceNativeRecoveryRegenerationOrigin,
	pending *referencePasswordMFAAnonymizationOrigin,
) {
	t.Helper()
	if w.target != target.user || enrollment.query.UserID != target.user || proof.query.UserID != target.user ||
		regeneration.query.UserID != target.user || pending == nil ||
		enrollment.query.CommandID == "" || proof.query.CommandID == "" || regeneration.query.CommandID == "" || w.pendingOTP.CommandID == "" {
		t.Fatal("genuine estate's captured originals do not share the exact target")
	}
	// Retain only existing credential-free recovery origins for the later real
	// completion continuation, never session bearers, TOTP secrets or OTP codes.
	w.totpEnrollment, w.proof, w.regeneration = enrollment, proof, regeneration
	w.pendingContinuation = pending.challenge
	w.before = observeReferenceGenuineMFAEstate(t, ctx, f.pool.Raw(), target.user)
	if w.before != (referenceGenuineMFAEstateSnapshot{totp: 1, pendingOTP: 1, recoverySets: 3, recoveryCodes: 30, signedProofs: 1, continuations: 2, devices: 1}) {
		t.Fatal("actual pre-admission producers did not instantiate the declared one-subject MFA estate")
	}
}

func (w *referenceGenuineMFAEstateFixture) admitted(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	workers reference.WorkerSet, config reference.StoreConfiguration, result identity.CommandResult,
) {
	t.Helper()
	if result.Outcome != identity.CommitOutcomeCommitted || result.UserAnonymize == nil || !result.UserAnonymize.LegalHold ||
		result.Binding.UserID != w.target || result.Binding.ActorID == identity.ActorID(w.target) ||
		observeReferenceGenuineMFAEstate(t, ctx, f.pool.Raw(), w.target) != w.before {
		t.Fatal("genuine held admission changed target custody or lost the independent administrator")
	}
	if w.complete != nil {
		w.complete(t, ctx, f, features, workers, config, result, w)
	}
}

type referenceGenuineMFAEstateSnapshot struct {
	totp, pendingOTP, recoverySets, recoveryCodes, signedProofs, continuations, devices int
}

// Independent persisted material observation, not a completion predicate.
func observeReferenceGenuineMFAEstate(t *testing.T, ctx context.Context, reader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, user identity.UserID) referenceGenuineMFAEstateSnapshot {
	t.Helper()
	var snapshot referenceGenuineMFAEstateSnapshot
	err := reader.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND encrypted_secret IS NOT NULL),
 (SELECT count(*) FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND identifier_id IS NOT NULL),
 (SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_mfa.recovery_codes c JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id) WHERE s.tenant_id=$1 AND s.user_id=$2 AND c.digest IS NOT NULL),
 (SELECT count(*) FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL),
 (SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2 AND original_scope IS NOT NULL),
 (SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2 AND digest IS NOT NULL)`, otpTenant, string(user)).Scan(
		&snapshot.totp, &snapshot.pendingOTP, &snapshot.recoverySets, &snapshot.recoveryCodes, &snapshot.signedProofs, &snapshot.continuations, &snapshot.devices)
	if err != nil {
		t.Fatal("observe the genuine pre-admission native MFA estate", err)
	}
	return snapshot
}
