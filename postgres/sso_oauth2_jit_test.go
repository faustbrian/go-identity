package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func ssoOAuth2JITIntentFixture() SSOOAuth2JITIntent {
	a := ssoOIDCSigninAccountFixture()
	a.Account.Provider = "sso.oauth2.v1." + strings.Repeat("a", 64)
	a.Account.Version, a.SocialLinkVersion, a.Credential.Credential.Version = 1, 1, 1
	a.Credential.UserAuthorityVersion, a.Credential.IdentifierAuthorityVersion, a.Credential.CredentialAuthorityVersion = 1, 1, 1
	return SSOOAuth2JITIntent{
		Account: a,
		Email: identity.Identifier{ID: "oauth2-email", UserID: a.Account.UserID, Kind: identity.IdentifierEmail,
			CanonicalValue: "new@enterprise.example", DisplayValue: "new@enterprise.example", Verified: true, Version: 1},
		ComparisonProfile: "canonical-email-v1", JITPolicyVersion: 2, MembershipPolicyVersion: 3,
		ValidUntil: time.Date(2026, 12, 21, 15, 0, 20, 0, time.UTC),
	}
}

func TestSSOOAuth2JITIntentBindsNativeProspectiveIdentity(t *testing.T) {
	intent := ssoOAuth2JITIntentFixture()
	field, err := SSOOAuth2JITIntentField(intent)
	if err != nil || field.Name != "sso.oauth2.jit.identity-intent" || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) != 32 {
		t.Fatal("OAuth2 creation did not produce its own digest-only command field", err)
	}
	for name, change := range map[string]func(*SSOOAuth2JITIntent){
		"canonical mailbox": func(i *SSOOAuth2JITIntent) { i.Email.CanonicalValue = "other@enterprise.example" },
		"provider subject":  func(i *SSOOAuth2JITIntent) { i.Account.Account.Subject = "other-subject" },
		"provider scope":    func(i *SSOOAuth2JITIntent) { i.Account.Account.Provider = "sso.oauth2.v1." + strings.Repeat("b", 64) },
		"prospective user": func(i *SSOOAuth2JITIntent) {
			i.Account.Account.UserID = "other-user"
			i.Account.Credential.Credential.UserID = "other-user"
			i.Email.UserID = "other-user"
		},
		"comparison profile": func(i *SSOOAuth2JITIntent) { i.ComparisonProfile = "canonical-email-v2" },
		"jit policy":         func(i *SSOOAuth2JITIntent) { i.JITPolicyVersion++ },
		"membership policy":  func(i *SSOOAuth2JITIntent) { i.MembershipPolicyVersion++ },
		"original deadline":  func(i *SSOOAuth2JITIntent) { i.ValidUntil = i.ValidUntil.Add(time.Microsecond) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := intent
			change(&changed)
			got, err := SSOOAuth2JITIntentField(changed)
			if err != nil || got.Name != field.Name || bytes.Equal(got.Value.Bytes, field.Value.Bytes) {
				t.Fatal("OAuth2 creation intent did not bind changed input", err)
			}
		})
	}
	spec, _ := ssoOAuth2SigninAccountCommand(t, intent.Account)
	spec.Fields = append(spec.Fields, field)
	command := ssoOIDCAccountPreAuthCommand(t, spec)
	if got, err := SSOOAuth2SigninAccount(command); err != nil || got != intent.Account {
		t.Fatal("OAuth2 prospective account could not use its original command profile", err)
	}
	if _, err := SSOOIDCSigninAccount(command); err == nil {
		t.Fatal("OAuth2 prospective account was relabelled as OIDC")
	}
}

func TestSSOOAuth2JITIntentRejectsForeignOrNonInitialIdentity(t *testing.T) {
	for name, change := range map[string]func(*SSOOAuth2JITIntent){
		"oidc namespace":       func(i *SSOOAuth2JITIntent) { i.Account.Account.Provider = "sso.oidc.v1." + strings.Repeat("a", 64) },
		"saml namespace":       func(i *SSOOAuth2JITIntent) { i.Account.Account.Provider = "sso.saml.v1." + strings.Repeat("a", 64) },
		"social namespace":     func(i *SSOOAuth2JITIntent) { i.Account.Account.Provider = "social" },
		"uppercase namespace":  func(i *SSOOAuth2JITIntent) { i.Account.Account.Provider = "sso.oauth2.v1." + strings.Repeat("A", 64) },
		"short namespace":      func(i *SSOOAuth2JITIntent) { i.Account.Account.Provider = "sso.oauth2.v1." + strings.Repeat("a", 63) },
		"unverified mailbox":   func(i *SSOOAuth2JITIntent) { i.Email.Verified = false },
		"different user":       func(i *SSOOAuth2JITIntent) { i.Email.UserID = "another" },
		"wrong identifier":     func(i *SSOOAuth2JITIntent) { i.Email.Kind = identity.IdentifierUsername },
		"already primary":      func(i *SSOOAuth2JITIntent) { i.Email.Primary = true },
		"retained account":     func(i *SSOOAuth2JITIntent) { i.Account.Account.Version++ },
		"retained social link": func(i *SSOOAuth2JITIntent) { i.Account.SocialLinkVersion++ },
		"retained reference":   func(i *SSOOAuth2JITIntent) { i.Account.Credential.Credential.Version++ },
		"retained authority":   func(i *SSOOAuth2JITIntent) { i.Account.Credential.UserAuthorityVersion++ },
		"wrong owner":          func(i *SSOOAuth2JITIntent) { i.Account.Credential.Credential.Owner = "identity/oauth" },
		"missing jit policy":   func(i *SSOOAuth2JITIntent) { i.JITPolicyVersion = 0 },
		"missing membership":   func(i *SSOOAuth2JITIntent) { i.MembershipPolicyVersion = 0 },
		"noncanonical expiry":  func(i *SSOOAuth2JITIntent) { i.ValidUntil = i.ValidUntil.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			intent := ssoOAuth2JITIntentFixture()
			change(&intent)
			var invalid identity.InvalidInputError
			if field, err := SSOOAuth2JITIntentField(intent); !errors.As(err, &invalid) || field.Name != "" {
				t.Fatal("invalid OAuth2 intent yielded a usable creation field", err)
			}
		})
	}
	old := ssoOIDCJITIntentFixture()
	old.Account.Account.Provider = "sso.oauth2.v1." + strings.Repeat("a", 64)
	if _, err := SSOOIDCJITIntentField(old); err == nil {
		t.Fatal("existing OIDC JIT API admitted an OAuth2 namespace")
	}
}

func TestSSOOAuth2JITRequiresOwnedRepositoryAndWork(t *testing.T) {
	for _, repository := range []*Repository{nil, {}} {
		if domain, err := NewSSOOAuth2JITDomain(repository, SSOOAuth2JITDomainConfig{}); err == nil || domain != nil {
			t.Fatal("unowned repository constructed an OAuth2 creation owner")
		}
		q := ProviderSigninAccountQuery{TenantID: "tenant", Provider: "sso.oauth2.v1." + strings.Repeat("a", 64), Issuer: "https://issuer.example", Subject: "subject"}
		if available, err := repository.SSOOAuth2SubjectAvailable(context.Background(), q); err == nil || available {
			t.Fatal("unowned repository returned subject availability")
		}
	}
	if user, err := (Work{}).SSOOAuth2JITUser(context.Background(), nil, identity.Command{}); err == nil || user != (identity.User{}) {
		t.Fatal("zero Work returned a new-user receipt")
	}
	var domain *SSOOAuth2JITDomain
	if user, err := domain.Apply(context.Background(), Work{}, nil, identity.Command{}, ssoOAuth2JITIntentFixture()); err == nil || user != (identity.User{}) {
		t.Fatal("zero Work created an OAuth2 user")
	}
}

func TestSSOOAuth2JITDiagnosticsDoNotPublishIntent(t *testing.T) {
	for _, value := range []any{ssoOAuth2JITIntentFixture(), SSOOAuth2JITDomainConfig{}, SSOOAuth2JITDomain{}} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("private OAuth2 creation metadata was serializable")
		}
		if text := fmt.Sprintf("%+v", value); !strings.Contains(text, "redacted") || strings.Contains(text, "enterprise.example") {
			t.Fatal("private OAuth2 creation metadata escaped diagnostic redaction")
		}
	}
}
