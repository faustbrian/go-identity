package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type ssoLastLoginOrganization struct{}

func (ssoLastLoginOrganization) ObserveOrganizationSession(context.Context, session.Session) (OrganizationSessionAuthorityObservation, error) {
	return OrganizationSessionAuthorityObservation{}, session.ErrUnauthenticated
}

func (ssoLastLoginOrganization) RequireOrganizationSession(context.Context, kernel.Work, kernel.FeatureExecutionContributor, session.Session) error {
	return session.ErrUnauthenticated
}

// Every SSO signin effect records only a method its policy allows, and the
// recording copy leaves the original effect unchanged.
func TestSSOSigninEffectsLastLoginMethodRequireAllowedMethod(t *testing.T) {
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	profile := func(method string) IdentifierAdmissionConfig {
		return IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: method, CredentialKind: identity.CredentialProvider, CredentialOwner: "sso"}
	}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"password", "sso"},
	})
	if err != nil {
		t.Fatal(err)
	}
	oidc, err := NewSSOOIDCSigninEffect(config, profile("sso-oidc"), ssoLastLoginOrganization{})
	if err != nil {
		t.Fatal(err)
	}
	saml, err := NewSSOSAMLSigninEffect(config, profile("sso-saml"), ssoLastLoginOrganization{})
	if err != nil {
		t.Fatal(err)
	}
	oauth2, err := NewSSOOAuth2SigninEffect(config, profile("sso-oauth2"), ssoLastLoginOrganization{})
	if err != nil {
		t.Fatal(err)
	}
	idp, err := NewSSOSAMLIDPConfirmationEffect(config, profile("sso-saml"), ssoLastLoginOrganization{})
	if err != nil {
		t.Fatal(err)
	}
	with := map[string]func(session.LastLoginMethodPolicy, session.LoginMethodID) (*ssoSigninEffect, error){
		"oidc": func(p session.LastLoginMethodPolicy, m session.LoginMethodID) (*ssoSigninEffect, error) {
			e, err := oidc.WithLastLoginMethod(p, m)
			return e.core(), err
		},
		"saml": func(p session.LastLoginMethodPolicy, m session.LoginMethodID) (*ssoSigninEffect, error) {
			e, err := saml.WithLastLoginMethod(p, m)
			return e.core(), err
		},
		"oauth2": func(p session.LastLoginMethodPolicy, m session.LoginMethodID) (*ssoSigninEffect, error) {
			e, err := oauth2.WithLastLoginMethod(p, m)
			return e.core(), err
		},
		"saml idp": func(p session.LastLoginMethodPolicy, m session.LoginMethodID) (*ssoSigninEffect, error) {
			e, err := idp.WithLastLoginMethod(p, m)
			return e.core(), err
		},
	}
	for name, selected := range with {
		for _, invalid := range []struct {
			policy session.LastLoginMethodPolicy
			method session.LoginMethodID
		}{{policy, "oidc:google"}, {session.LastLoginMethodPolicy{}, "sso"}} {
			if core, err := selected(invalid.policy, invalid.method); core != nil || !errors.Is(err, session.ErrInvalidSessionCommand) {
				t.Fatal("SSO recorder accepted an unselected method", name, invalid.method, err)
			}
		}
		core, err := selected(policy, "sso")
		if err != nil || core == nil || core.lastLogin == nil || core.method != "sso" {
			t.Fatal("SSO recorder did not select its method", name, err)
		}
	}
	if oidc.core().lastLogin != nil || saml.core().lastLogin != nil || oauth2.core().lastLogin != nil || idp.core().lastLogin != nil {
		t.Fatal("SSO recorder changed the original effect")
	}
	var nilOIDC *SSOOIDCSigninEffect
	if e, err := nilOIDC.WithLastLoginMethod(policy, "sso"); e != nil || err == nil {
		t.Fatal("nil SSO effect admitted a recorder")
	}
}
