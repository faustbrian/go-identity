package reference

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/username"
)

type nopOperationHook struct{}

func (nopOperationHook) Before(_ context.Context, _ identity.BeforeHookInput) (identity.BeforeHookResult, error) {
	return identity.BeforeHookResult{Decision: identity.BeforeHookContinue}, nil
}
func (nopOperationHook) After(context.Context, identity.AfterHookInput) error { return nil }

func TestOperationHooksSelectOnlyConfiguredOwners(t *testing.T) {
	runner, err := identity.NewHookRunner([]identity.Hook{nopOperationHook{}}, identity.HookRunnerConfig{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	both := StoreConfiguration{OTP: &OTPSendConfiguration{}, PasswordSignup: &PasswordSignupConfiguration{}}
	for name, tc := range map[string]struct {
		c  StoreConfiguration
		h  *OperationHooksConfiguration
		ok bool
	}{
		"unselected":        {both, nil, true},
		"both":              {both, &OperationHooksConfiguration{Runner: runner, Operations: []string{PasswordSignupHookOperation, EmailOTPSendHookOperation}}, true},
		"no runner":         {both, &OperationHooksConfiguration{Operations: []string{EmailOTPSendHookOperation}}, false},
		"none selected":     {both, &OperationHooksConfiguration{Runner: runner}, false},
		"duplicate":         {both, &OperationHooksConfiguration{Runner: runner, Operations: []string{EmailOTPSendHookOperation, EmailOTPSendHookOperation}}, false},
		"other operation":   {both, &OperationHooksConfiguration{Runner: runner, Operations: []string{"identity.otp.signin"}}, false},
		"signup unselected": {StoreConfiguration{OTP: &OTPSendConfiguration{}}, &OperationHooksConfiguration{Runner: runner, Operations: []string{PasswordSignupHookOperation}}, false},
		"otp unselected":    {StoreConfiguration{}, &OperationHooksConfiguration{Runner: runner, Operations: []string{EmailOTPSendHookOperation}}, false},
	} {
		if err := tc.h.validate(tc.c); (err == nil) != tc.ok {
			t.Fatal(name, err)
		}
	}
	for name, preset := range map[string]StoreConfiguration{
		"OTP coordinator":       {OTP: &OTPSendConfiguration{Coordinator: kernel.CoordinatorConfig{Hooks: runner}}},
		"OTP hook operations":   {OTP: &OTPSendConfiguration{Coordinator: kernel.CoordinatorConfig{HookOperations: []string{EmailOTPSendHookOperation}}}},
		"signup service runner": {PasswordSignup: &PasswordSignupConfiguration{Native: passwordpg.SignupConfig{Hooks: runner}}},
		"signup coordinator":    {PasswordSignup: &PasswordSignupConfiguration{Native: passwordpg.SignupConfig{Coordinator: kernel.CoordinatorConfig{Hooks: runner}}}},
	} {
		if err := (*OperationHooksConfiguration)(nil).validate(preset); err == nil {
			t.Fatal("preset hooks accepted:", name)
		}
	}
	selected := &OperationHooksConfiguration{Runner: runner, Operations: []string{PasswordSignupHookOperation}}
	if selected.signupRunner(nil) != runner || selected.signupRunner(&username.Policy{}) != nil {
		t.Fatal("username signup received the password signup runner")
	}
	h := &OperationHooksConfiguration{Runner: runner, Operations: []string{EmailOTPSendHookOperation}}
	if h.runnerFor(EmailOTPSendHookOperation) != runner || h.runnerFor(PasswordSignupHookOperation) != nil {
		t.Fatal("runner handed to the wrong owner")
	}
}
