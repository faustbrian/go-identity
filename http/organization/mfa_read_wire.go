package organizationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func mfaPasswordReadWire(op organization.Operation, cookie session.CookiePolicy, includeScheme bool) *identityhttp.WireOperation {
	// Safe response/query shapes are identical to the existing reads. Replace
	// only this explicitly selected profile's credential policy and description.
	wire := operationWire(op)
	var definition map[string]any
	_ = json.Unmarshal(wire.Definition, &definition)
	definition["description"] = "Explicit completed password/MFA cookie-only current organization read. Exactly one configured secure session cookie and HTTPS host-mapped tenant are required; Authorization, mixed/duplicate credentials, request keys, body/trailers and caller tenant/actor overrides are forbidden. The actual native password/MFA owner revalidates current factor, session, membership and exact operation policy. Shared rate.safe admission and original bounded session validity apply; no session refresh, CSRF mutation, active-organization selection, bearer conversion or reusable authority is provided. Returns only the existing safe organization/membership projection and bounded exclusive member page; errors disclose no partial view. Idempotency-Key is forbidden."
	definition["security"] = []any{map[string]any{"OrganizationMFAPasswordCookie": []string{}}}
	wire.Definition, _ = json.Marshal(definition)
	if includeScheme {
		attributes, _ := cookie.DeletionAttributes()
		scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": attributes.Name, "description": "Exact configured secure completed password/MFA session cookie. No Authorization or fallback credential."})
		wire.SecuritySchemes = []identityhttp.WireComponent{{Name: "OrganizationMFAPasswordCookie", Definition: scheme}}
	}
	return wire
}
