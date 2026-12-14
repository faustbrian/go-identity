package organizationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func mfaTeamListWire(cookie session.CookiePolicy, includeScheme bool) *identityhttp.WireOperation {
	wire := cookieReadWire(organization.ListMyTeams, cookie, includeScheme, "OrganizationMFAPasswordCookie", "completed password/MFA")
	var definition map[string]any
	_ = json.Unmarshal(wire.Definition, &definition)
	definition["description"] = "Explicit completed password/MFA cookie-only current-self team read. Exactly one configured secure session cookie and HTTPS host-mapped tenant are required; Authorization, mixed/duplicate credentials, request keys, body/trailers and caller tenant, actor or user selectors are forbidden. The genuine native owner revalidates the exact session, current password/MFA factor, compatible organization/team membership and operation policy. Shared rate.safe admission and original bounded session validity apply; no session refresh, CSRF mutation, active-team selection, bearer conversion or reusable authority is provided. Exactly organizationID, required canonical decimal limit 1..100 and optional nonempty exclusive bytewise team-ID cursor are accepted. Results contain only the existing safe team metadata and observed organization version; pagination is not a snapshot. Empty final pages retain an empty teams array. Errors disclose no partial page. Idempotency-Key is forbidden."
	wire.Definition, _ = json.Marshal(definition)
	return wire
}
