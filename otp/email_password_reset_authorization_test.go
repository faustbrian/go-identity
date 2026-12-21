package otp_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func TestEmailPasswordResetContinuationRetainsSessionlessOriginalScope(t *testing.T) {
	base := boundPreAuthSpec(t)
	base.Binding.Intent.Purpose = session.PreAuthEmailOTPPasswordRecovery
	base.Binding.Intent.Action = session.EmailOTPPasswordRecoveryAction
	base.Binding.Intent.CallbackURL = ""
	base.Binding.Intent.Remember = session.RememberPolicy{}
	base.Binding.Intent.IdentifierBinding = [32]byte{71}
	scope := digestScopeSpec(t)
	scope.AuthorizationBinding = [32]byte{}
	scope.Purpose, scope.Channel, scope.SubjectID = otp.PurposePasswordReset, otp.ChannelEmail, "user"
	scope.TargetID = "password"
	scope.PolicyVersion = base.Binding.Intent.PolicyVersion
	record, err := session.NewPreAuthTransaction(base)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := otp.NewBoundPreAuthAuthorization(record)
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := otp.NewContinuation(scope, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal("exact email-code recovery continuation denied", err)
	}
	original, err := continuation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if original.RememberPolicy != (session.RememberPolicy{}) {
		t.Fatal("reset invented a final session choice")
	}
	for name, mutate := range map[string]func(*otp.DigestScopeSpec){
		"signin":         func(s *otp.DigestScopeSpec) { s.Purpose = otp.PurposeSignin },
		"verification":   func(s *otp.DigestScopeSpec) { s.Purpose = otp.PurposeEmailVerification },
		"stepup":         func(s *otp.DigestScopeSpec) { s.Purpose = otp.PurposeStepUp },
		"SMS":            func(s *otp.DigestScopeSpec) { s.Channel = otp.ChannelSMS },
		"no subject":     func(s *otp.DigestScopeSpec) { s.SubjectID = "" },
		"foreign tenant": func(s *otp.DigestScopeSpec) { s.TenantID = "other" },
		"foreign policy": func(s *otp.DigestScopeSpec) { s.PolicyVersion++ },
		"caller binding": func(s *otp.DigestScopeSpec) { s.AuthorizationBinding = [32]byte{9} },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := scope
			mutate(&foreign)
			if _, err := otp.NewContinuation(foreign, flow, session.RememberPolicy{}); !errors.Is(err, otp.ErrInvalidAuthorization) {
				t.Fatalf("foreign reset scope: %v", err)
			}
		})
	}
	if _, err := otp.NewContinuation(scope, flow, rememberPolicy(t)); !errors.Is(err, otp.ErrInvalidAuthorization) {
		t.Fatalf("reset accepted remember choice: %v", err)
	}
	for name, mutate := range map[string]func(*session.PreAuthTransactionSpec){
		"mailbox":    func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.IdentifierBinding[0]++ },
		"cookie":     func(s *session.PreAuthTransactionSpec) { s.Cookie.Sum[0]++ },
		"nonce":      func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.Nonce[0]++ },
		"generation": func(s *session.PreAuthTransactionSpec) { s.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			mutate(&changed)
			replacement, err := session.NewPreAuthTransaction(changed)
			if err != nil {
				t.Fatal(err)
			}
			other, err := otp.NewBoundPreAuthAuthorization(replacement)
			if err != nil {
				t.Fatal(err)
			}
			bound, err := otp.NewContinuation(scope, other, session.RememberPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := bound.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			if foreign.Scope.AuthorizationBinding == original.Scope.AuthorizationBinding {
				t.Fatal("original browser custody omitted")
			}
		})
	}
}
