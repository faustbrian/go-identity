package reference

import (
	"testing"

	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// Selecting email/password sign-in CAPTCHA replaces the admission policy.
// Every password-first MFA counter still on the original policy moves to the
// selected one, so TOTP, recovery and OTP completion and the TOTP (with its
// active step-up), OTP-factor and security-key enrollments keep composing; a
// counter on a foreign policy is left for its owner to refuse.
func TestPasswordSigninCaptchaRebindsMFACounters(t *testing.T) {
	original, _ := routerPolicy(t)
	foreign, err := original.WithMagicLinkRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	counters := func(p risk.Policy) riskpg.Config {
		return riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{Policy: p}}
	}
	for _, durable := range []bool{false, true} {
		c := StoreConfiguration{PasswordSignin: &PasswordSigninConfiguration{
			TOTP:     &PasswordTOTPConfiguration{Counters: counters(original)},
			Recovery: &PasswordRecoveryConfiguration{Counters: counters(original)},
			OTP:      &PasswordOTPConfiguration{Counters: counters(foreign)},
		}}
		c.PasswordSignin.Native.Transport = password.CookieSignin
		c.MFAEnrollment = &MFAEnrollmentConfiguration{}
		c.MFAEnrollment.Native.Counters = counters(original)
		c.MFAOTPEnrollment = &MFAOTPEnrollmentConfiguration{}
		c.MFAOTPEnrollment.Native.Counters = counters(original)
		c.SecurityKeys = &SecurityKeyConfiguration{Enrollment: &SecurityKeyEnrollmentConfiguration{}}
		c.SecurityKeys.Enrollment.Native.Counters = counters(original)
		c.Velocity.Native.Policy = original
		if durable {
			c.DurableAdmission = &DurableAdmissionConfiguration{Policy: original}
		}
		selected, err := selectPasswordSigninCaptchaRisk(c)
		if err != nil {
			t.Fatal(err)
		}
		policy := selected.Velocity.Native.Policy
		if durable {
			policy = selected.DurableAdmission.Policy
		}
		if policy == original {
			t.Fatal("CAPTCHA selection kept the original policy")
		}
		for name, got := range map[string]risk.Policy{
			"password TOTP":         selected.PasswordSignin.TOTP.Counters.CommandCounters.Policy,
			"password recovery":     selected.PasswordSignin.Recovery.Counters.CommandCounters.Policy,
			"TOTP enrollment":       selected.MFAEnrollment.Native.Counters.CommandCounters.Policy,
			"OTP-factor enrollment": selected.MFAOTPEnrollment.Native.Counters.CommandCounters.Policy,
			"security-key enroll":   selected.SecurityKeys.Enrollment.Native.Counters.CommandCounters.Policy,
		} {
			if got != policy {
				t.Fatal("CAPTCHA selection left a counter on the original policy:", name)
			}
		}
		if selected.PasswordSignin.OTP.Counters.CommandCounters.Policy != foreign {
			t.Fatal("CAPTCHA selection rebound a counter on a foreign policy")
		}
		if c.PasswordSignin.TOTP.Counters.CommandCounters.Policy != original || c.MFAOTPEnrollment.Native.Counters.CommandCounters.Policy != original {
			t.Fatal("CAPTCHA selection mutated the borrowed configuration")
		}
	}
}

// Username and verified-phone TOTP completion counters move with the
// selected policy as well.
func TestSigninCaptchaRebindsUsernameAndPhoneTOTPCounters(t *testing.T) {
	original, _ := routerPolicy(t)
	selected, err := original.WithUsernamePasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	c := StoreConfiguration{
		Username:    &UsernameConfiguration{TOTP: &UsernameTOTPConfiguration{}},
		PhoneSignin: &PhoneSigninConfiguration{TOTP: &PhoneTOTPConfiguration{}},
	}
	c.Username.TOTP.Completion.Counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: original}
	c.PhoneSignin.TOTP.Completion.Counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: original}
	out := rebindPasswordMFACounters(c, original, selected)
	if out.Username.TOTP.Completion.Counters.CommandCounters.Policy != selected || out.PhoneSignin.TOTP.Completion.Counters.CommandCounters.Policy != selected {
		t.Fatal("username or phone TOTP completion stayed on the original policy")
	}
	if c.Username.TOTP.Completion.Counters.CommandCounters.Policy != original {
		t.Fatal("rebinding mutated the borrowed username configuration")
	}
}
