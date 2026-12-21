package session

import (
	"errors"
	"testing"
)

func TestEmailOTPResetPreAuthIsSessionlessAndPurposeBound(t *testing.T) {
	token, key, login := preAuthFixture(t)
	spec := login
	spec.Binding.Intent.Purpose = PreAuthEmailOTPPasswordRecovery
	spec.Binding.Intent.Action = EmailOTPPasswordRecoveryAction
	spec.Binding.Intent.CallbackURL = ""
	spec.Binding.Intent.Remember = RememberPolicy{}
	spec.Binding.Intent.IdentifierBinding = [32]byte{71}
	var err error
	spec.Cookie, err = token.PreAuthDigest(key, spec.Binding)
	if err != nil {
		t.Fatal("selected sessionless email-code browser unavailable", err)
	}
	record, err := NewPreAuthTransaction(spec)
	if err != nil || record.Check(spec.Binding.IssuedAt, spec.Binding, spec.Cookie) != nil {
		t.Fatal("original email-code browser rejected", err)
	}
	if !errors.Is(record.Check(spec.Binding.ExpiresAt, spec.Binding, spec.Cookie), ErrPreAuthDenied) {
		t.Fatal("original email-code browser expiry renewed")
	}
	for name, mutate := range map[string]func(*PreAuthTransactionSpec){
		"login purpose":   func(s *PreAuthTransactionSpec) { s.Binding.Intent.Purpose = PreAuthSessionIssuance },
		"phone purpose":   func(s *PreAuthTransactionSpec) { s.Binding.Intent.Purpose = PreAuthPhonePasswordRecovery },
		"login action":    func(s *PreAuthTransactionSpec) { s.Binding.Intent.Action = "identity.otp.signin" },
		"phone action":    func(s *PreAuthTransactionSpec) { s.Binding.Intent.Action = "identity.phone.password-reset-request" },
		"link redirect":   func(s *PreAuthTransactionSpec) { s.Binding.Intent.CallbackURL = "https://example.test/reset" },
		"remember choice": func(s *PreAuthTransactionSpec) { s.Binding.Intent.Remember = login.Binding.Intent.Remember },
		"unbound mailbox": func(s *PreAuthTransactionSpec) { s.Binding.Intent.IdentifierBinding = [32]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := spec
			mutate(&foreign)
			if _, err := NewPreAuthTransaction(foreign); err == nil {
				t.Fatal("foreign recovery profile admitted")
			}
			if _, err := token.PreAuthDigest(key, foreign.Binding); err == nil {
				t.Fatal("foreign recovery cookie derived")
			}
		})
	}
	changed := spec
	changed.Binding.Intent.IdentifierBinding[0]++
	changed.Cookie, err = token.PreAuthDigest(key, changed.Binding)
	if err != nil || changed.Cookie == spec.Cookie || record.Check(spec.Binding.IssuedAt, spec.Binding, changed.Cookie) == nil {
		t.Fatal("original mailbox commitment not bound into cookie")
	}
	login.Binding.Intent.Action = EmailOTPPasswordRecoveryAction
	if _, err := NewPreAuthTransaction(login); err == nil {
		t.Fatal("login session policy admitted the selected recovery action")
	}
	if _, err := token.PreAuthDigest(key, login.Binding); err == nil {
		t.Fatal("login cookie framing admitted the selected recovery action")
	}
}

func TestEmailOTPResetIssuerRetainsOriginalNoSessionIntent(t *testing.T) {
	login, _, executor, clock := preAuthIssuerFixture(t)
	config := login.config
	config.Purpose = PreAuthEmailOTPPasswordRecovery
	config.Action = EmailOTPPasswordRecoveryAction
	config.CallbackURL = ""
	issuer, err := NewPreAuthIssuer(executor, config)
	if err != nil {
		t.Fatal("selected email-code recovery issuer unavailable", err)
	}
	input := PreAuthPrepareInput{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", CorrelationID: "email-code-reset", IdentifierBinding: [32]byte{71}}
	prepared, err := issuer.Prepare(input)
	if err != nil {
		t.Fatal(err)
	}
	command, ok := prepared.Command()
	if !ok || login.originalProfile(command) || !issuer.originalProfile(command) {
		t.Fatal("recovery and signin issuer custody crossed")
	}
	original, err := command.Record.Bindings()
	if err != nil || original.Binding.Intent.Purpose != PreAuthEmailOTPPasswordRecovery || original.Binding.Intent.Remember != (RememberPolicy{}) || !original.Binding.IssuedAt.Equal(clock.now) {
		t.Fatal("issuer invented session policy or changed original timeline", err)
	}
	_, _, loginSpec := preAuthFixture(t)
	input.Remember = loginSpec.Binding.Intent.Remember
	if _, err := issuer.Prepare(input); err == nil {
		t.Fatal("recovery issuer accepted final session choice")
	}
}
