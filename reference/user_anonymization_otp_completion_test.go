package reference

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func otpCompletionTestConfig(t *testing.T) (StoreConfiguration, ReferenceDependencies) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	c := StoreConfiguration{
		OTP: &OTPSendConfiguration{Timeout: 3 * time.Second, Store: otppg.ContributorConfig{Schema: "otp_store", LockoutKey: [32]byte{0x61}}},
		UserAnonymization: &UserAnonymizationConfiguration{RetentionPolicyVersion: 1,
			ConsumerContracts: map[string]kernel.StatusConsumerContract{"identity/otp": {Version: 1, Fingerprint: [32]byte{9}}},
			OTPCompletion:     &UserAnonymizationOTPCompletionConfig{CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: key}}},
	}
	return c, ReferenceDependencies{PostgreSQL: &database.Pool{}}
}

// Startup refuses the OTP consumer while any composed OTP consuming owner has
// no recoverer, naming that owner.
func TestUserAnonymizationOTPRefusesUncoveredConsumingOwners(t *testing.T) {
	c, d := otpCompletionTestConfig(t)
	for owner, f := range map[string]*featureState{
		"email.otpChange":    {email: &emailState{otpChange: &otppg.EmailChangeService{}}},
		"passwordOTP":        {passwordOTP: &PasswordOTPLoginCompletionService{}},
		"firstPassword":      {firstPassword: &firstPasswordState{}},
		"oauthFirstPassword": {oauthFirstPassword: &oauthFirstPasswordState{}},
		"phoneChange":        {phoneChange: &phoneChangeState{}},
		"emailOTPReset":      {emailOTPReset: &emailOTPResetState{}},
		"phonePasswordReset": {phonePasswordReset: &phonePasswordResetState{}},
	} {
		state, err := composeUserAnonymizationOTP(c, d, f)
		var invalid identity.InvalidInputError
		if state != nil || !errors.As(err, &invalid) || !strings.HasSuffix(invalid.Field, owner) {
			t.Fatal("an uncovered OTP consuming owner was composed", owner, err)
		}
	}
}

// Without the selection, without the otp contract or without OTP, nothing or
// a refusal is composed; a graph with no consuming owner composes empty routes.
func TestUserAnonymizationOTPComposition(t *testing.T) {
	c, d := otpCompletionTestConfig(t)
	unselected := c
	none := *c.UserAnonymization
	none.OTPCompletion = nil
	unselected.UserAnonymization = &none
	if state, err := composeUserAnonymizationOTP(unselected, d, &featureState{}); state != nil || err != nil {
		t.Fatal("an unselected OTP consumer was composed", err)
	}
	noOTP := c
	noOTP.OTP = nil
	if _, err := composeUserAnonymizationOTP(noOTP, d, &featureState{}); err == nil {
		t.Fatal("the OTP consumer composed without OTP")
	}
	noContract := c
	contracts := *c.UserAnonymization
	contracts.ConsumerContracts = map[string]kernel.StatusConsumerContract{}
	noContract.UserAnonymization = &contracts
	if _, err := composeUserAnonymizationOTP(noContract, d, &featureState{}); err == nil {
		t.Fatal("the OTP consumer composed without its contract")
	}
	state, err := composeUserAnonymizationOTP(c, d, &featureState{})
	if err != nil || state == nil || len(state.routes) != 0 || state.selection.ID != "identity/otp" {
		t.Fatal("an OTP graph without consuming owners did not compose", err)
	}
}
