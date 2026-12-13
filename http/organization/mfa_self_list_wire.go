package organizationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func mfaSelfListWire(cookie session.CookiePolicy, includeScheme bool) *identityhttp.WireOperation {
	wire := cookieReadWire(organization.ListOrganizations, cookie, includeScheme, "OrganizationMFAPasswordCookie", "completed password/MFA")
	var definition map[string]any
	_ = json.Unmarshal(wire.Definition, &definition)
	definition["description"] = "Explicit completed password/MFA cookie-only current-self organization discovery. Exactly one configured secure session cookie and HTTPS host-mapped tenant are required; Authorization, mixed/duplicate credentials, request keys, body/trailers and caller tenant, actor or organization selectors are forbidden. The genuine native owner revalidates current password/MFA credential, factor, session, membership and per-organization policy. Shared rate.safe admission and original bounded session validity apply; no session refresh, CSRF mutation, active-organization selection, bearer conversion or reusable authority is provided. Required canonical decimal limit is 1..200 with no default; optional opaque native cursor is passed unchanged. Results contain only the existing safe organization metadata in bytewise organization-ID order; pagination is not a snapshot and earlier additions require restarting. Empty final pages retain an empty organizations array. Errors disclose no partial page. Idempotency-Key is forbidden."
	wire.Definition, _ = json.Marshal(definition)
	return wire
}
