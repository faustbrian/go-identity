package organizationhttp

import (
	"encoding/json"
	"fmt"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func passkeySelfListWire(cookie session.CookiePolicy, includeScheme bool) *identityhttp.WireOperation {
	return cookieSelfListWire(cookie, includeScheme, "OrganizationPasskeyCookie", "passkey-only", "RP, passkey credential")
}

func cookieSelfListWire(cookie session.CookiePolicy, includeScheme bool, scheme, profile, credentialOwner string) *identityhttp.WireOperation {
	wire := cookieReadWire(organization.ListOrganizations, cookie, includeScheme, scheme, profile)
	var definition map[string]any
	_ = json.Unmarshal(wire.Definition, &definition)
	definition["description"] = fmt.Sprintf("Explicit %s cookie-only current-self organization discovery. Exactly one configured secure session cookie and HTTPS host-mapped tenant are required; Authorization, mixed/duplicate credentials, request keys, body/trailers and caller tenant, actor or organization selectors are forbidden. The genuine native owner revalidates current %s, factor, session, membership and per-organization policy. Shared rate.safe admission and original bounded session validity apply; no session refresh, CSRF mutation, active-organization selection, bearer conversion or reusable authority is provided. Required canonical decimal limit is 1..200 with no default; optional opaque native cursor is passed unchanged. Results contain only the existing safe organization metadata in bytewise organization-ID order; pagination is not a snapshot and earlier additions require restarting. Empty final pages retain an empty organizations array. Errors disclose no partial page. Idempotency-Key is forbidden.", profile, credentialOwner)
	wire.Definition, _ = json.Marshal(definition)
	return wire
}
