package postgres

import (
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// ProviderLoginMethod is the durable last-login method ID a successful signin
// through provider records: "oauth:<provider ID>" for a plain OAuth 2.0
// provider, which proves identity through user info, and "oidc:<provider ID>"
// otherwise. One Tap and the redirect flow of the same provider share it.
func ProviderLoginMethod(provider oauth.Provider) session.LoginMethodID {
	if _, plain := provider.(oauth.OAuth2UserInfoFacts); plain {
		return session.LoginMethodID("oauth:" + provider.ID())
	}
	return session.LoginMethodID("oidc:" + provider.ID())
}
