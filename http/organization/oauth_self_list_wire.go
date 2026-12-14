package organizationhttp

import (
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func oauthSelfListWire(cookie session.CookiePolicy, includeScheme bool) *identityhttp.WireOperation {
	return cookieSelfListWire(cookie, includeScheme, "OrganizationOAuthCookie", "ordinary social OAuth", "linked provider credential")
}
