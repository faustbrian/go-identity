package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestMFAOAuthCredentialRequiresProtectedNativeScope(t *testing.T) {
	for _, ctx := range []context.Context{nil, t.Context()} {
		if now, err := (Work{}).RequireMFAOAuthCredential(ctx, nil, CredentialAdmission{}); err == nil || !now.IsZero() {
			t.Fatal("unowned completion exposed provider credential authority")
		}
		if now, err := (Work{}).RequireMFAOAuthPreparationCredential(ctx, nil, identity.Command{}, CredentialAdmission{}); err == nil || !now.IsZero() {
			t.Fatal("unowned preparation exposed provider credential authority")
		}
		if now, err := (MFATOTPAttemptWork{}).RequireOAuthCredential(ctx, nil, CredentialAdmission{}); err == nil || !now.IsZero() {
			t.Fatal("unowned attempt exposed provider credential authority")
		}
		if now, err := (MFAOTPAttemptWork{}).RequireOAuthCredential(ctx, nil, CredentialAdmission{}); err == nil || !now.IsZero() {
			t.Fatal("unowned OTP attempt exposed provider credential authority")
		}
		if now, err := (MFARecoveryAttemptWork{}).RequireOAuthCredential(ctx, nil, CredentialAdmission{}); err == nil || !now.IsZero() {
			t.Fatal("unowned recovery attempt exposed provider credential authority")
		}
	}
}

func TestMFAOAuthCredentialKeepsOriginalAnonymousCommand(t *testing.T) {
	for _, method := range []string{"totp-verify", "otp-verify", "recovery-use", "security-key-assert-verify"} {
		t.Run(method, func(t *testing.T) {
			b, p := mfaCompletionPlanFixture(t, method)
			expected := CredentialAdmission{Credential: identity.CredentialRef{ID: "oauth-credential", TenantID: b.TenantID, UserID: p.MFACompletion.UserID, Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 1}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}
			selected, err := mfaOAuthCredentialBinding(b, *p.MFACompletion, expected)
			if err != nil || selected.UserID != p.MFACompletion.UserID || b.UserID != "" {
				t.Fatal("selected eligibility changed the original anonymous binding", err)
			}
			selected.UserID = ""
			if selected != b {
				t.Fatal("credential eligibility retargeted another command field")
			}
			for name, mutate := range map[string]func(*identity.CommandBinding, *CredentialAdmission){
				"selected user":  func(b *identity.CommandBinding, _ *CredentialAdmission) { b.UserID = p.MFACompletion.UserID },
				"no browser":     func(b *identity.CommandBinding, _ *CredentialAdmission) { b.AnonymousFlowID = "" },
				"other op":       func(b *identity.CommandBinding, _ *CredentialAdmission) { b.OperationID = "identity.mfa.totp-step-up" },
				"other schema":   func(b *identity.CommandBinding, _ *CredentialAdmission) { b.SchemaID = "mfa-totp-step-up" },
				"schema version": func(b *identity.CommandBinding, _ *CredentialAdmission) { b.SchemaVersion++ },
				"other user":     func(_ *identity.CommandBinding, c *CredentialAdmission) { c.Credential.UserID = "other-user" },
				"other tenant":   func(_ *identity.CommandBinding, c *CredentialAdmission) { c.Credential.TenantID = "other-tenant" },
				"passkey": func(_ *identity.CommandBinding, c *CredentialAdmission) {
					c.Credential.Kind = identity.CredentialPasskey
				},
				"password owner": func(_ *identity.CommandBinding, c *CredentialAdmission) { c.Credential.Owner = "identity/password" },
				"no user epoch":  func(_ *identity.CommandBinding, c *CredentialAdmission) { c.UserAuthorityVersion = 0 },
				"no credential epoch": func(_ *identity.CommandBinding, c *CredentialAdmission) {
					c.CredentialAuthorityVersion = 0
				},
			} {
				input, credential := b, expected
				mutate(&input, &credential)
				if selected, err := mfaOAuthCredentialBinding(input, *p.MFACompletion, credential); err == nil || selected != (identity.CommandBinding{}) {
					t.Fatal(name, "admitted")
				}
			}
		})
	}
}
