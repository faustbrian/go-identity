package password_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
)

func TestEmailOTPResetProfileKeepsCanonicalPathAndCannotBecomeLinkReset(t *testing.T) {
	c, original := resetProfileFixture(t)
	c.MaximumLifetime = 5 * time.Minute
	original.ExpiresAt = original.IssuedAt.Add(c.MaximumLifetime)
	original.FactorVersion = 11
	selected := password.EmailOTPResetGrantSpec{Reset: original, FlowID: "AQEBAQEBAQEBAQEBAQEBAQ", ChallengeID: original.OriginCommandID, VerificationVersion: 3, PolicyVersion: 9, BrowserBinding: [32]byte{71}}
	profile, err := password.NewEmailOTPResetProfile(c)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := profile.Payload(selected)
	if err != nil || payload.Operation != identity.OTPPasswordResetOperation().OperationID || payload.Caveats["password.recovery-path"] != "emailed_password_reset" || payload.Caveats["password.reset-profile"] != "email-otp-v1" {
		t.Fatal("selected code reset lost genuine canonical emailed capability", err)
	}
	grant := signResetGrant(t, payload, original.IssuedAt.Add(time.Second))
	if err := profile.Authorize(grant, selected, original.IssuedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	ordinary, err := password.NewResetProfile(c)
	if err != nil {
		t.Fatal(err)
	}
	if ordinary.Authorize(grant, original, original.IssuedAt.Add(time.Second)) == nil {
		t.Fatal("ordinary link reset admitted hidden selected proof")
	}
	linkPayload, err := ordinary.Payload(original)
	if err != nil {
		t.Fatal(err)
	}
	link := signResetGrant(t, linkPayload, original.IssuedAt.Add(time.Second))
	if profile.Authorize(link, selected, original.IssuedAt.Add(time.Second)) == nil {
		t.Fatal("selected code reset admitted ordinary link proof")
	}
	for name, mutate := range map[string]func(*password.EmailOTPResetGrantSpec){
		"browser":             func(s *password.EmailOTPResetGrantSpec) { s.BrowserBinding[0]++ },
		"flow":                func(s *password.EmailOTPResetGrantSpec) { s.FlowID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"challenge":           func(s *password.EmailOTPResetGrantSpec) { s.ChallengeID = "AgICAgICAgICAgICAgICAg" },
		"verified generation": func(s *password.EmailOTPResetGrantSpec) { s.VerificationVersion++ },
		"policy":              func(s *password.EmailOTPResetGrantSpec) { s.PolicyVersion++ },
		"factor":              func(s *password.EmailOTPResetGrantSpec) { s.Reset.FactorVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := selected
			mutate(&foreign)
			if profile.Authorize(grant, foreign, original.IssuedAt.Add(time.Second)) == nil {
				t.Fatal("signed original code reset scope substituted")
			}
		})
	}
	if profile.Authorize(grant, selected, original.ExpiresAt) == nil {
		t.Fatal("exclusive original expiry renewed")
	}
}

func TestEmailOTPResetProfileRejectsZeroPolicyAndIncompleteOriginalBinding(t *testing.T) {
	c, original := resetProfileFixture(t)
	c.MaximumLifetime = 5 * time.Minute
	original.ExpiresAt = original.IssuedAt.Add(c.MaximumLifetime)
	original.FactorVersion = 11
	selected := password.EmailOTPResetGrantSpec{Reset: original, FlowID: "AQEBAQEBAQEBAQEBAQEBAQ", ChallengeID: original.OriginCommandID, VerificationVersion: 3, PolicyVersion: 9, BrowserBinding: [32]byte{71}}
	var zero password.EmailOTPResetProfile
	if _, err := zero.Payload(selected); !errors.Is(err, password.ErrInvalidReset) {
		t.Fatal("zero selected profile accepted original intent", err)
	}
	if err := zero.Authorize(capability.Grant{}, selected, original.IssuedAt); !errors.Is(err, password.ErrInvalidReset) {
		t.Fatal("zero selected profile accepted a grant", err)
	}
	if _, err := password.NewEmailOTPResetProfile(password.ResetProfileConfig{}); !errors.Is(err, password.ErrInvalidReset) {
		t.Fatal("zero reset policy was accepted", err)
	}
	tooLong := c
	tooLong.MaximumLifetime = 10*time.Minute + time.Second
	if _, err := password.NewEmailOTPResetProfile(tooLong); !errors.Is(err, password.ErrInvalidReset) {
		t.Fatal("selected profile exceeded the native OTP lifetime ceiling", err)
	}
	maximum := c
	maximum.MaximumLifetime = 10 * time.Minute
	if _, err := password.NewEmailOTPResetProfile(maximum); err != nil {
		t.Fatal("selected profile rejected the native OTP lifetime ceiling", err)
	}
	profile, err := password.NewEmailOTPResetProfile(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*password.EmailOTPResetGrantSpec){
		"flow":                func(s *password.EmailOTPResetGrantSpec) { s.FlowID = "" },
		"challenge":           func(s *password.EmailOTPResetGrantSpec) { s.ChallengeID = "" },
		"verified generation": func(s *password.EmailOTPResetGrantSpec) { s.VerificationVersion = 0 },
		"policy":              func(s *password.EmailOTPResetGrantSpec) { s.PolicyVersion = 0 },
		"browser":             func(s *password.EmailOTPResetGrantSpec) { s.BrowserBinding = [32]byte{} },
		"factor":              func(s *password.EmailOTPResetGrantSpec) { s.Reset.FactorVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			incomplete := selected
			mutate(&incomplete)
			if _, err := profile.Payload(incomplete); !errors.Is(err, password.ErrInvalidReset) {
				t.Fatal("incomplete original selected intent was accepted", err)
			}
		})
	}
}
