package postgres

import (
	"bytes"
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func ssoSAMLJITIntentFixture() SSOSAMLJITIntent {
	a := ssoOIDCSigninAccountFixture()
	a.Account.Issuer = "urn:example:saml:idp"
	a.Account.Provider = "sso.saml.v1." + strings.Repeat("a", 64)
	a.Account.Version, a.SocialLinkVersion, a.Credential.Credential.Version = 1, 1, 1
	a.Credential.UserAuthorityVersion, a.Credential.IdentifierAuthorityVersion, a.Credential.CredentialAuthorityVersion = 1, 1, 1
	return SSOSAMLJITIntent{
		Account: a,
		Email: identity.Identifier{ID: "saml-email", UserID: a.Account.UserID, Kind: identity.IdentifierEmail,
			CanonicalValue: "new@enterprise.example", DisplayValue: "new@enterprise.example", Verified: true, Version: 1},
		ComparisonProfile: "canonical-email-v1", JITPolicyVersion: 2, MembershipPolicyVersion: 3,
		ValidUntil: time.Date(2026, 12, 21, 15, 0, 20, 0, time.UTC),
	}
}

func TestSSOSAMLJITIntentBindsNativeProspectiveIdentity(t *testing.T) {
	intent := ssoSAMLJITIntentFixture()
	field, err := SSOSAMLJITIntentField(intent)
	if err != nil || field.Name != "sso.saml.jit.identity-intent" || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) != 32 {
		t.Fatal("SAML creation did not produce its own digest-only command field", err)
	}
	for name, change := range map[string]func(*SSOSAMLJITIntent){
		"canonical mailbox": func(i *SSOSAMLJITIntent) { i.Email.CanonicalValue = "other@enterprise.example" },
		"provider subject":  func(i *SSOSAMLJITIntent) { i.Account.Account.Subject = "other-subject" },
		"provider scope":    func(i *SSOSAMLJITIntent) { i.Account.Account.Provider = "sso.saml.v1." + strings.Repeat("b", 64) },
		"prospective user": func(i *SSOSAMLJITIntent) {
			i.Account.Account.UserID = "other-user"
			i.Account.Credential.Credential.UserID = "other-user"
			i.Email.UserID = "other-user"
		},
		"comparison profile": func(i *SSOSAMLJITIntent) { i.ComparisonProfile = "canonical-email-v2" },
		"jit policy":         func(i *SSOSAMLJITIntent) { i.JITPolicyVersion++ },
		"membership policy":  func(i *SSOSAMLJITIntent) { i.MembershipPolicyVersion++ },
		"original deadline":  func(i *SSOSAMLJITIntent) { i.ValidUntil = i.ValidUntil.Add(time.Microsecond) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := intent
			change(&changed)
			got, err := SSOSAMLJITIntentField(changed)
			if err != nil || got.Name != field.Name || bytes.Equal(got.Value.Bytes, field.Value.Bytes) {
				t.Fatal("SAML creation intent did not bind changed input", err)
			}
		})
	}
	spec, _ := samlSigninAccountCommand(t, intent.Account)
	spec.Fields = append(spec.Fields, field)
	command := ssoOIDCAccountPreAuthCommand(t, spec)
	if got, err := SSOSAMLSigninAccount(command); err != nil || got != intent.Account {
		t.Fatal("SAML prospective account could not use its original command profile", err)
	}
	for _, decode := range []func(identity.Command) (ProviderAccountAdmission, error){SSOOIDCSigninAccount, SSOOAuth2SigninAccount} {
		if _, err := decode(command); err == nil {
			t.Fatal("SAML prospective account was relabelled as another protocol")
		}
	}
}

func TestSSOSAMLJITIntentRejectsForeignOrNonInitialIdentity(t *testing.T) {
	for name, change := range map[string]func(*SSOSAMLJITIntent){
		"oidc namespace":       func(i *SSOSAMLJITIntent) { i.Account.Account.Provider = "sso.oidc.v1." + strings.Repeat("a", 64) },
		"oauth2 namespace":     func(i *SSOSAMLJITIntent) { i.Account.Account.Provider = "sso.oauth2.v1." + strings.Repeat("a", 64) },
		"social namespace":     func(i *SSOSAMLJITIntent) { i.Account.Account.Provider = "social" },
		"uppercase namespace":  func(i *SSOSAMLJITIntent) { i.Account.Account.Provider = "sso.saml.v1." + strings.Repeat("A", 64) },
		"short namespace":      func(i *SSOSAMLJITIntent) { i.Account.Account.Provider = "sso.saml.v1." + strings.Repeat("a", 63) },
		"unverified mailbox":   func(i *SSOSAMLJITIntent) { i.Email.Verified = false },
		"different user":       func(i *SSOSAMLJITIntent) { i.Email.UserID = "another" },
		"wrong identifier":     func(i *SSOSAMLJITIntent) { i.Email.Kind = identity.IdentifierUsername },
		"already primary":      func(i *SSOSAMLJITIntent) { i.Email.Primary = true },
		"retained account":     func(i *SSOSAMLJITIntent) { i.Account.Account.Version++ },
		"retained social link": func(i *SSOSAMLJITIntent) { i.Account.SocialLinkVersion++ },
		"retained reference":   func(i *SSOSAMLJITIntent) { i.Account.Credential.Credential.Version++ },
		"retained authority":   func(i *SSOSAMLJITIntent) { i.Account.Credential.UserAuthorityVersion++ },
		"wrong owner":          func(i *SSOSAMLJITIntent) { i.Account.Credential.Credential.Owner = "identity/oauth" },
		"missing jit policy":   func(i *SSOSAMLJITIntent) { i.JITPolicyVersion = 0 },
		"missing membership":   func(i *SSOSAMLJITIntent) { i.MembershipPolicyVersion = 0 },
		"noncanonical expiry":  func(i *SSOSAMLJITIntent) { i.ValidUntil = i.ValidUntil.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			intent := ssoSAMLJITIntentFixture()
			change(&intent)
			var invalid identity.InvalidInputError
			if field, err := SSOSAMLJITIntentField(intent); !errors.As(err, &invalid) || field.Name != "" {
				t.Fatal("invalid SAML intent yielded a usable creation field", err)
			}
		})
	}
	old := ssoOIDCJITIntentFixture()
	old.Account.Account.Provider = "sso.saml.v1." + strings.Repeat("a", 64)
	if _, err := SSOOIDCJITIntentField(old); err == nil {
		t.Fatal("existing OIDC JIT API admitted a SAML namespace")
	}
	oauth := ssoOAuth2JITIntentFixture()
	oauth.Account.Account.Provider = ssoSAMLJITIntentFixture().Account.Account.Provider
	if _, err := SSOOAuth2JITIntentField(oauth); err == nil {
		t.Fatal("existing OAuth2 JIT API admitted a SAML namespace")
	}
}

func TestSSOSAMLJITRequiresOwnedRepositoryAndWork(t *testing.T) {
	for _, repository := range []*Repository{nil, {}} {
		if domain, err := NewSSOSAMLJITDomain(repository, SSOSAMLJITDomainConfig{}); err == nil || domain != nil {
			t.Fatal("unowned repository constructed an SAML creation owner")
		}
		q := ProviderSigninAccountQuery{TenantID: "tenant", Provider: "sso.saml.v1." + strings.Repeat("a", 64), Issuer: "https://issuer.example", Subject: "subject"}
		if available, err := repository.SSOSAMLSubjectAvailable(context.Background(), q); err == nil || available {
			t.Fatal("unowned repository returned subject availability")
		}
	}
	if user, err := (Work{}).SSOSAMLJITUser(context.Background(), nil, identity.Command{}); err == nil || user != (identity.User{}) {
		t.Fatal("zero Work returned a new-user receipt")
	}
	var domain *SSOSAMLJITDomain
	if user, err := domain.Apply(context.Background(), Work{}, nil, identity.Command{}, ssoSAMLJITIntentFixture()); err == nil || user != (identity.User{}) {
		t.Fatal("zero Work created an SAML user")
	}
}

func TestSSOSAMLJITDiagnosticsDoNotPublishIntent(t *testing.T) {
	for _, value := range []any{ssoSAMLJITIntentFixture(), SSOSAMLJITDomainConfig{}, SSOSAMLJITDomain{}} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("private SAML creation metadata was serializable")
		}
		text, ok := value.(encoding.TextMarshaler)
		if !ok {
			t.Fatal("private SAML creation metadata lacks text serialization refusal")
		}
		if _, err := text.MarshalText(); err == nil {
			t.Fatal("private SAML creation metadata was text serializable")
		}
		if text := fmt.Sprintf("%+v", value); !strings.Contains(text, "redacted") || strings.Contains(text, "enterprise.example") {
			t.Fatal("private SAML creation metadata escaped diagnostic redaction")
		}
	}
}
