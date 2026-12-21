package postgres

import (
	"context"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestEmailOTPResetConfirmationKeepsCodeCapabilityPasswordBrowser(t *testing.T) {
	codec, _, phone, authority, original := phoneRecoveryCommandFixture(t)
	spec, _ := phone.PhonePasswordResetInputFeature()
	password, proof, code, _, _ := phone.PhonePasswordResetInputCustody()
	cookie, _ := phone.PhonePasswordResetPreAuthCookie()
	spec.Operation = identity.OTPPasswordResetOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	f, _ := original.Bindings()
	f.Binding.Intent.Purpose = session.PreAuthEmailOTPPasswordRecovery
	f.Binding.Intent.Action = session.EmailOTPPasswordRecoveryAction
	f.Binding.Intent.CallbackURL = ""
	f.Binding.Intent.PolicyVersion = spec.Binding.PolicyVersion
	key, _ := session.NewDigestKey(3, []byte("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"))
	token, _ := session.ParseToken(cookie.Token())
	f.Cookie, _ = token.PreAuthDigest(key, f.Binding)
	original, err := session.NewPreAuthTransaction(f)
	if err != nil {
		t.Fatal(err)
	}
	flow, _ := otp.NewBoundPreAuthAuthorization(original)
	destination, _ := otp.NewDestinationInput("recipient@example.test")
	continuation, err := otp.NewContinuation(otp.DigestScopeSpec{TenantID: string(spec.Binding.TenantID), SubjectID: string(spec.Binding.UserID), Purpose: otp.PurposePasswordReset, Channel: otp.ChannelEmail, Destination: destination, ChallengeID: "AgICAgICAgICAgICAgICAg", TargetID: spec.Binding.RecordID, PolicyVersion: spec.Binding.PolicyVersion, Generation: 1}, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := codec.issuers[7].PrepareForCommand(context.Background(), spec.Binding, spec.Operation, continuation, otp.AttemptModeConsume, 1, code)
	if err != nil {
		t.Fatal(err)
	}
	input, err := identity.NewFeatureOTPPasswordResetInputCommand(spec, password, proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	mapped, plan, err := codec.MapEmailPasswordResetWithAuthority(context.Background(), attempt, 3, input, authority)
	if err != nil {
		t.Fatal("original compound input cannot enter native attempt custody", err)
	}
	if _, ok := mapped.Feature(); ok {
		t.Fatal("selected input downgraded into generic code-only feature")
	}
	_, retainedProof, retainedCode, retainedCookie, ok := mapped.OTPPasswordResetInputCustody()
	wantCode, _ := code.CommandDigest([32]byte{1}, "selected-code-test")
	gotCode, codeErr := retainedCode.CommandDigest([32]byte{1}, "selected-code-test")
	if !ok || retainedProof.ValidateBounds(32, 4096) != nil || codeErr != nil || wantCode != gotCode || retainedCookie.Token() != cookie.Token() {
		t.Fatal("compound mapping lost original custody")
	}
	if _, err := codec.restoreAttempt(mapped, plan); err != nil {
		t.Fatal("native codec cannot restore compound input", err)
	}
	native := &Contributor{global: "deployment", namespace: "users", codec: codec, preauth: &preAuthProfile{keys: map[uint32]session.DigestKey{3: key}}, emailOTPReset: true}
	if err := native.ValidateOTPAttemptCommand(mapped, plan); err != nil {
		t.Fatal("native original admission rejected exact input", err)
	}
	ordinary := *native
	ordinary.emailOTPReset = false
	if err := ordinary.ValidateOTPAttemptCommand(mapped, plan); err == nil {
		t.Fatal("ordinary contributor promoted selected compound input")
	}
	hash, err := primitive.ParseEncodedHash("$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5", primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	metadata, _ := mapped.OTPPasswordResetInputFeature()
	generated, err := identity.NewFeatureOTPPasswordResetCommand(metadata, hash, retainedProof, retainedCode, retainedCookie)
	if err != nil {
		t.Fatal(err)
	}
	if err := native.ValidateOTPAttemptCommand(generated, plan); err != nil {
		t.Fatal("native consuming reservation rejected generated conjunction", err)
	}
	foreign := spec
	foreign.Binding.UserID = "other"
	if changed, e := identity.NewFeatureOTPPasswordResetInputCommand(foreign, password, proof, code, auth.NewBearerCredential(cookie.Token())); e == nil {
		if _, _, e := codec.MapEmailPasswordResetWithAuthority(context.Background(), attempt, 3, changed, authority); e == nil {
			t.Fatal("foreign original subject admitted")
		}
	}
}
