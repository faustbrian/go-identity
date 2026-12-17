//go:build integration

package reference_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

// Select before enrollment/password-MFA copy the graph's actual risk policy.
// Three real humans need six distinct confirmation/login commands. The native
// catalog caps CredentialMutation at five: retain that ceiling and all native
// dimensions, but let setup charges expire through the supported clock path.
// The same selected short-window approach is used by the OTP replacement
// fixture in password_signup_server_integration_test.go.
func configureReferenceAdminMFARecoveryIssueSetupBudget(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	selected, err := c.Velocity.Native.Policy.Admit("identity.mfa.totp-verify")
	if err != nil {
		t.Fatal("select native setup risk policy", err)
	}
	config := registrationRiskPolicyConfig(selected.PolicyVersion, false)
	for i := range config.Profiles {
		profile := &config.Profiles[i]
		if profile.Class != risk.CredentialMutation {
			continue
		}
		if !reflect.DeepEqual(*profile, selected.Profile) {
			t.Fatal("M13 setup no longer consumes the expected native credential-mutation policy")
		}
		profile.Window, profile.EvidenceTTL = 15*time.Second, 15*time.Second
	}
	policy, err := risk.NewPolicy(config)
	if err != nil {
		t.Fatal("configure bounded native setup window", err)
	}
	c.Velocity.Native.Policy = policy
}

// Call after the independently authenticated administrator and approver exist,
// before registering/enrolling/signing in the target. No counter, factor,
// authentication timestamp, approval or policy authority row is rewritten.
func waitReferenceAdminMFARecoveryIssueSetupBudget(t *testing.T, ctx context.Context, c reference.StoreConfiguration) {
	t.Helper()
	selected, err := c.PasswordSignin.TOTP.Counters.CommandCounters.Policy.Admit("identity.mfa.totp-verify")
	if err != nil || selected.Profile.Window != 15*time.Second || selected.Profile.Limit != 5 {
		t.Fatal("M13 setup window changed or native five-attempt ceiling was lost")
	}
	timer := time.NewTimer(selected.Profile.Window + time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("M13 setup deadline expired while waiting for the real counter window")
	}
}
