package reference

import (
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/session"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// socialOAuthLastLoginMethods lists the provider method IDs durable history
// records for social OAuth signins: "oidc:<provider>" or "oauth:<provider>"
// for each configured provider the policy allows. With social signup selected
// the same completion owner signs existing accounts in; a created account has
// no consent yet, so it records nothing.
func socialOAuthLastLoginMethods(c StoreConfiguration) []session.LoginMethodID {
	if c.Session == nil || !c.Session.LastLoginMethodHistory || c.Session.LastLoginMethod == nil ||
		c.SocialOAuth == nil || c.SocialOAuth.Signin == nil {
		return nil
	}
	var methods []session.LoginMethodID
	for _, provider := range c.SocialOAuth.Providers {
		if method := oauthpg.ProviderLoginMethod(provider); c.Session.LastLoginMethod.Allows(method) {
			methods = append(methods, method)
		}
	}
	return methods
}

// oneTapLastLoginMethod is the provider method ID durable history records for
// One Tap signins, shared with that provider's redirect flow. With One Tap
// signup selected the same completion owner signs existing accounts in.
func oneTapLastLoginMethod(c StoreConfiguration) (session.LoginMethodID, bool) {
	if c.Session == nil || !c.Session.LastLoginMethodHistory || c.Session.LastLoginMethod == nil ||
		c.OneTap == nil || c.OneTap.Completion == nil || c.OneTap.Start.Provider == nil {
		return "", false
	}
	method := oauthpg.ProviderLoginMethod(c.OneTap.Start.Provider)
	return method, c.Session.LastLoginMethod.Allows(method)
}

// enterpriseSSOLastLoginSelected reports that durable history records every
// enterprise SSO signin (OIDC, OAuth 2.0, SAML SP- and IdP-initiated) as the
// single organization-free "sso" method. Every enterprise owner issues into
// the observations' session store.
func enterpriseSSOLastLoginSelected(c StoreConfiguration) bool {
	return c.Session != nil && c.Session.LastLoginMethodHistory && c.Session.LastLoginMethod != nil &&
		c.Session.LastLoginMethod.Allows(ssopg.LoginMethod) &&
		(c.EnterpriseOIDC != nil || c.EnterpriseOAuth2 != nil || c.EnterpriseSAML != nil)
}

// enterpriseSSOLastLogin returns the policy copy an enterprise completion
// records with. A caller-preset policy is refused: the graph owns selection.
func enterpriseSSOLastLogin(c StoreConfiguration, preset *session.LastLoginMethodPolicy) (*session.LastLoginMethodPolicy, bool) {
	if preset != nil {
		return nil, false
	}
	if !enterpriseSSOLastLoginSelected(c) {
		return nil, true
	}
	lastLogin := *c.Session.LastLoginMethod
	return &lastLogin, true
}

// providerLastLoginRecorded reports that a wired provider signin records method.
func providerLastLoginRecorded(c StoreConfiguration, method session.LoginMethodID) bool {
	if method == ssopg.LoginMethod {
		return enterpriseSSOLastLoginSelected(c)
	}
	for _, selected := range socialOAuthLastLoginMethods(c) {
		if selected == method {
			return true
		}
	}
	selected, ok := oneTapLastLoginMethod(c)
	return ok && selected == method
}
