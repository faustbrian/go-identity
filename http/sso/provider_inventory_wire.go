package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerInventoryWire(op, cookieName string) *identityhttp.WireOperation {
	const identifier = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[!-~]+$"}`
	const cursor = `{"type":"string","maxLength":512,"description":"Opaque UTF-8 cursor, at most 512 encoded bytes; forwarded unchanged."}`
	const domain = `{"type":"string","minLength":1,"maxLength":253,"description":"Canonical ASCII domain under the native organization domain policy."}`
	const provider = `{"type":"object","additionalProperties":false,"required":["id","organizationID","protocol","version","enabled","verifiedDomains","mappingVersion","enforcementVersion"],"properties":{"id":` + identifier + `,"organizationID":` + identifier + `,"protocol":{"enum":["oidc","oauth2","saml"]},"version":` + directoryWireVersion + `,"enabled":{"type":"boolean"},"verifiedDomains":{"type":"array","maxItems":128,"uniqueItems":true,"items":` + domain + `},"mappingVersion":` + directoryWireVersion + `,"enforcementVersion":` + directoryWireVersion + `}}`
	parameters := `[{"name":"providerID","in":"query","required":true,"schema":` + identifier + `}]`
	result := `{"type":"object","additionalProperties":false,"required":["provider"],"properties":{"provider":` + provider + `}}`
	summary := "Read one safe provider in the trusted organization"
	if op == providerInventoryList {
		parameters = `[{"name":"organizationID","in":"query","required":true,"schema":` + identifier + `},{"name":"cursor","in":"query","required":false,"schema":` + cursor + `},{"name":"limit","in":"query","required":true,"schema":{"type":"integer","minimum":1,"maximum":100}}]`
		result = `{"type":"object","additionalProperties":false,"required":["page"],"properties":{"page":{"type":"array","maxItems":100,"items":` + provider + `},"nextCursor":` + cursor + `}}`
		summary = "List a bounded page of safe providers in the trusted organization"
	}
	definition, err := json.Marshal(map[string]any{
		"operationId": op, "summary": summary,
		"description": "Requires the original current primary session cookie, shared safe-read quota and native current org:sso-read authority in the selected trusted organization. The required list organizationID corroborates that organization and cannot override it. Provider and cursor selectors are exact and bounded. No Idempotency-Key, Authorization bearer, request body, trailer or CSRF token is accepted. Returns only detached safe metadata, never provider configuration or credentials.",
		"security":    json.RawMessage(`[{"SSOProviderInventorySession":[]}]`), "parameters": json.RawMessage(parameters),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Currently authorized safe provider metadata.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid or unsupported request."}`),
			"403": json.RawMessage(`{"description":"Cookie, tenant, organization or current native authorization denied without enumeration."}`),
			"429": json.RawMessage(`{"description":"Shared safe-read quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority or provider read unavailable; no provider metadata is disclosed."}`),
		},
	})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	wire := &identityhttp.WireOperation{Definition: definition}
	// The feature selects both reads together; shared components are declared
	// once because the renderer rejects duplicate declarations.
	if op == providerInventoryGet {
		cookie, err := json.Marshal(map[string]string{"type": "apiKey", "in": "cookie", "name": cookieName})
		if err != nil {
			return &identityhttp.WireOperation{}
		}
		wire.SecuritySchemes = []identityhttp.WireComponent{{Name: "SSOProviderInventorySession", Definition: cookie}}
	}
	return wire
}
