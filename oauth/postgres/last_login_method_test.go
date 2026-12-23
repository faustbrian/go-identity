package postgres

import (
	"testing"

	"github.com/faustbrian/go-identity/oauth"
)

type lastLoginOIDCProvider struct{ oauth.Provider }

func (lastLoginOIDCProvider) ID() string { return "google" }

type lastLoginOAuth2Provider struct{ oauth.Provider }

func (lastLoginOAuth2Provider) ID() string { return "github" }

func (lastLoginOAuth2Provider) OAuth2Profile() oauth.OAuth2UserInfoProfile {
	return oauth.OAuth2UserInfoProfile{}
}

func TestProviderLoginMethodNamesProtocolAndProvider(t *testing.T) {
	if got := ProviderLoginMethod(lastLoginOIDCProvider{}); got != "oidc:google" {
		t.Fatal("OIDC provider method", got)
	}
	if got := ProviderLoginMethod(lastLoginOAuth2Provider{}); got != "oauth:github" {
		t.Fatal("plain OAuth 2.0 provider method", got)
	}
}
