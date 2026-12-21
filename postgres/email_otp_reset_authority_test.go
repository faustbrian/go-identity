package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func emailOTPResetSuccessorFixture(t *testing.T) (Work, identity.CommandBinding, CredentialAdmission) {
	t.Helper()
	w, binding, original := phoneResetSuccessorFixture(t)
	op := identity.OTPPasswordResetOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	w.state.binding, w.state.feature.Operation = binding, op
	return w, binding, original
}

// Only private same-Work mapping is exercised here. Native composition must
// separately prove signature, primary fences, code consumption and atomicity.
func TestEmailOTPResetFinalizationUsesOnlyItsKernelCreatedSuccessor(t *testing.T) {
	w, binding, original := emailOTPResetSuccessorFixture(t)
	want := original
	want.Credential = w.state.replacementReceipt.Credential
	want.CredentialAuthorityVersion = w.state.replacementReceipt.AfterAuthorityVersion
	if got, err := otpMutationCredential(w, binding, original); err != nil || got != want {
		t.Fatal("selected OTP cannot finalize its own exact password successor", err)
	}
	user := UserAuthorityAdmission{UserAuthorityVersion: original.UserAuthorityVersion, IdentifierAuthorityVersion: original.IdentifierAuthorityVersion, CredentialAuthorityVersion: original.CredentialAuthorityVersion}
	after := user
	after.CredentialAuthorityVersion = want.CredentialAuthorityVersion
	if got, err := otpMutationUser(w, binding, user); err != nil || got != after {
		t.Fatal("selected OTP lost independent user/security epoch distinctions", err)
	}
	for name, mutate := range map[string]func(*workState, *identity.CommandBinding, *CredentialAdmission){
		"foreign command":      func(_ *workState, b *identity.CommandBinding, _ *CredentialAdmission) { b.CommandID = "foreign" },
		"different credential": func(_ *workState, _ *identity.CommandBinding, a *CredentialAdmission) { a.Credential.ID = "foreign" },
		"newly observed epoch": func(_ *workState, _ *identity.CommandBinding, a *CredentialAdmission) { a.CredentialAuthorityVersion++ },
		"no receipt":           func(s *workState, _ *identity.CommandBinding, _ *CredentialAdmission) { s.replacementReceipt = nil },
		"different predecessor": func(s *workState, _ *identity.CommandBinding, _ *CredentialAdmission) {
			s.resetIntent.Replacement.ExpectedAuthorityVersion++
		},
		"skipped successor": func(s *workState, _ *identity.CommandBinding, _ *CredentialAdmission) {
			s.replacementReceipt.AfterAuthorityVersion++
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, b, admission := emailOTPResetSuccessorFixture(t)
			mutate(candidate.state, &b, &admission)
			if _, err := otpMutationCredential(candidate, b, admission); err == nil {
				t.Fatal("foreign or unproven successor replaced original authority")
			}
		})
	}
}
