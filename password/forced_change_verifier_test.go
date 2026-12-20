package password

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestForcedPasswordComparisonNeverBecomesOrdinaryVerification(t *testing.T) {
	config, snapshot, request := verificationFixture(t)
	editVerificationSnapshot(&snapshot, func(s *credentialSnapshot) {
		s.Authority.ForcedChangeGeneration = 2
		s.Authority.ForcedChangeCredentialID = s.Authority.Credential.ID
	})
	config.Repository = verificationReadFunc(func(context.Context, CredentialKey) (CredentialSnapshot, error) { return snapshot, nil })
	service, err := NewPasswordVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := service.VerifyPassword(t.Context(), request)
	if err != nil || ordinary != (PasswordVerification{}) {
		t.Fatal("pending password became ordinary verification")
	}
	forced := VerifyForcedPasswordChangeRequest{Verification: request, Generation: 2}
	got, err := service.VerifyForcedPasswordChange(t.Context(), forced)
	if err != nil || !got.Matched || got.CredentialVersion != 2 || got.Generation != 2 {
		t.Fatal("exact current pending password failed change-only comparison", err)
	}
	for _, generation := range []uint64{0, 1, 3} {
		forced.Generation = generation
		got, err := service.VerifyForcedPasswordChange(t.Context(), forced)
		if generation == 0 {
			if err == nil || got != (ForcedPasswordChangeVerification{}) {
				t.Fatal("zero generation selected ordinary verifier")
			}
		} else if err != nil || got != (ForcedPasswordChangeVerification{}) {
			t.Fatal("different pending generation matched")
		}
	}
	forced.Generation = 2
	wrong, _ := primitive.NewSecret([]byte("wrong-public-test"))
	defer wrong.Destroy()
	forced.Verification.Password = wrong
	if got, err := service.VerifyForcedPasswordChange(t.Context(), forced); err != nil || got != (ForcedPasswordChangeVerification{}) {
		t.Fatal("wrong pending password matched")
	}
}

func TestForcedPasswordComparisonRechecksOriginalRequirement(t *testing.T) {
	for name, edit := range map[string]func(*identity.CredentialAuthorityRecord){
		"cleared": func(a *identity.CredentialAuthorityRecord) {
			a.ForcedChangeGeneration = 0
			a.ForcedChangeCredentialID = ""
		},
		"foreign anchor": func(a *identity.CredentialAuthorityRecord) { a.ForcedChangeCredentialID = "other-password" },
		"new generation": func(a *identity.CredentialAuthorityRecord) { a.Credential.Version++; a.ForcedChangeGeneration++ },
		"revoked":        func(a *identity.CredentialAuthorityRecord) { a.Enabled = false },
		"blocked":        func(a *identity.CredentialAuthorityRecord) { a.User.Status = identity.StatusSuspended },
	} {
		t.Run(name, func(t *testing.T) {
			config, snapshot, request := verificationFixture(t)
			editVerificationSnapshot(&snapshot, func(s *credentialSnapshot) {
				s.Authority.ForcedChangeGeneration = 2
				s.Authority.ForcedChangeCredentialID = s.Authority.Credential.ID
			})
			reads := 0
			config.Repository = verificationReadFunc(func(context.Context, CredentialKey) (CredentialSnapshot, error) {
				reads++
				if reads == 2 {
					editVerificationSnapshot(&snapshot, func(s *credentialSnapshot) { edit(&s.Authority) })
				}
				return snapshot, nil
			})
			service, err := NewPasswordVerifier(config)
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.VerifyForcedPasswordChange(t.Context(), VerifyForcedPasswordChangeRequest{Verification: request, Generation: 2})
			if err != nil || got != (ForcedPasswordChangeVerification{}) {
				t.Fatal("changed current requirement produced change-only comparison")
			}
		})
	}
}
