package postgres

import (
	"bytes"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func oauthSignupIntentFixture() OAuthSignupIntent {
	account := signinAccountFixture()
	account.Account.Provider = "generic"
	account.Account.Version, account.SocialLinkVersion, account.Credential.Credential.Version = 1, 1, 1
	account.Credential.UserAuthorityVersion, account.Credential.IdentifierAuthorityVersion, account.Credential.CredentialAuthorityVersion = 1, 1, 1
	return OAuthSignupIntent{
		Account: account,
		Email: identity.Identifier{ID: "new-identifier", UserID: account.Account.UserID, Kind: identity.IdentifierEmail,
			CanonicalValue: "new@signup.example", DisplayValue: "new@signup.example", Verified: true, Version: 1, NormalizationProfile: "canonical-email", NormalizationVersion: 1},
		ComparisonProfile: "canonical-email-v1", PolicyVersion: 2,
		ValidUntil: time.Date(2026, 11, 22, 15, 0, 20, 0, time.UTC),
	}
}

func TestOAuthSignupIntentBindsProspectiveAccountAndPolicy(t *testing.T) {
	intent := oauthSignupIntentFixture()
	field, err := OAuthSignupIntentField(intent)
	if err != nil || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) != 32 {
		t.Fatal("signup creation did not produce a digest-only command field", err)
	}
	for name, change := range map[string]func(*OAuthSignupIntent){
		"canonical mailbox":  func(i *OAuthSignupIntent) { i.Email.CanonicalValue = "other@signup.example" },
		"provider subject":   func(i *OAuthSignupIntent) { i.Account.Account.Subject = "other-subject" },
		"comparison profile": func(i *OAuthSignupIntent) { i.ComparisonProfile = "canonical-email-v2" },
		"signup policy":      func(i *OAuthSignupIntent) { i.PolicyVersion++ },
		"original deadline":  func(i *OAuthSignupIntent) { i.ValidUntil = i.ValidUntil.Add(time.Microsecond) },
	} {
		t.Run(name, func(t *testing.T) {
			modified := intent
			change(&modified)
			changed, err := OAuthSignupIntentField(modified)
			if err != nil || changed.Name != field.Name || bytes.Equal(changed.Value.Bytes, field.Value.Bytes) {
				t.Fatal("original prospective intent did not bind changed field", err)
			}
		})
	}
}

func TestOAuthSignupIntentRejectsNonInitialAndUnverifiedState(t *testing.T) {
	for name, change := range map[string]func(*OAuthSignupIntent){
		"unverified":          func(i *OAuthSignupIntent) { i.Email.Verified = false },
		"different user":      func(i *OAuthSignupIntent) { i.Email.UserID = "another" },
		"wrong identifier":    func(i *OAuthSignupIntent) { i.Email.Kind = identity.IdentifierUsername },
		"already primary":     func(i *OAuthSignupIntent) { i.Email.Primary = true },
		"retained reference":  func(i *OAuthSignupIntent) { i.Account.Credential.Credential.Version++ },
		"wrong owner":         func(i *OAuthSignupIntent) { i.Account.Credential.Credential.Owner = "sso" },
		"noncanonical expiry": func(i *OAuthSignupIntent) { i.ValidUntil = i.ValidUntil.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			intent := oauthSignupIntentFixture()
			change(&intent)
			if field, err := OAuthSignupIntentField(intent); err == nil || field.Name != "" {
				t.Fatal("invalid intent yielded a usable signup creation field")
			}
		})
	}
}
