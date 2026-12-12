package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerRegisterOIDCWire(cookieName string, discovery bool) *identityhttp.WireOperation {
	const issuer = `{"type":"string","minLength":1,"maxLength":2048,"pattern":"^https://","description":"Exact issuer bytes; must match staticMetadata.issuer. No query or fragment."}`
	const endpoint = `{"type":"string","minLength":1,"maxLength":4096,"pattern":"^https://","description":"Complete static HTTPS endpoint under the native OIDC metadata policy; no fragment or user information."}`
	const metadata = `{"type":"object","additionalProperties":false,"required":["issuer","authorizationEndpoint","tokenEndpoint","jwksURI"],"properties":{"issuer":` + issuer + `,"authorizationEndpoint":` + endpoint + `,"tokenEndpoint":` + endpoint + `,"jwksURI":` + endpoint + `}}`
	const claim = `{"type":"string","maxLength":128,"pattern":"^[!-~]*$"}`
	const mapping = `{"type":"object","additionalProperties":false,"required":["version","subjectClaim"],"properties":{"version":` + directoryWireVersion + `,"subjectClaim":` + directoryWireProvider + `,"emailClaim":` + claim + `,"verifiedEmailClaim":` + claim + `,"displayNameClaim":` + claim + `}}`
	const domains = `{"type":"array","minItems":1,"maxItems":128,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":253,"description":"Exact canonical ASCII domain under native organization policy; a pending requirement, not proof of ownership."}}`
	const staticBody = `{"type":"object","additionalProperties":false,"required":["issuer","staticMetadata","domains","mapping"],"properties":{"issuer":` + issuer + `,"staticMetadata":` + metadata + `,"domains":` + domains + `,"mapping":` + mapping + `}}`
	const discoveredBody = `{"type":"object","additionalProperties":false,"required":["mode","domains","mapping"],"properties":{"mode":{"const":"discovery"},"domains":` + domains + `,"mapping":` + mapping + `}}`
	const result = `{"type":"object","additionalProperties":false,"required":["providerID","version","enabled","mappingVersion","verificationRequirementCount","completion"],"properties":{"providerID":` + directoryWireProvider + `,"version":{"const":1},"enabled":{"const":false},"mappingVersion":` + directoryWireVersion + `,"verificationRequirementCount":{"type":"integer","minimum":1,"maximum":128,"description":"Exactly one pending verification requirement per requested domain; not verified ownership."},"completion":` + directoryWireCompletion + `}}`
	body := staticBody
	summary := "Register one disabled static OIDC provider in the trusted organization"
	description := "Requires original same-origin current primary session cookie, separate synchronizer, native org:sso-write authority, shared admin quota and exactly one Idempotency-Key. Preserve the complete original input and key on retry. Organization and stable command/provider identities are native server-owned, never request selectors. Static metadata is validated without discovery or endpoint fetching; top-level issuer must match metadata issuer exactly. Domains remain pending verification requirements. Flat mapping claims confer no roles or privileges. No discovery, credentials, dispatch, command, organization, enabled flag or protocol override is accepted. Returns only the safe disabled v1 projection, exact pending count and original committed receipt. Denied, unknown and reconciliation outcomes disclose no success projection."
	invalid := json.RawMessage(`{"description":"Invalid, duplicate, unsupported or out-of-bound static input."}`)
	if discovery {
		body = `{"oneOf":[` + staticBody + `,` + discoveredBody + `]}`
		summary = "Register one disabled OIDC provider using static or approved discovery metadata"
		description = "Requires original same-origin current primary session cookie, separate synchronizer, native org:sso-write authority, shared admin quota and exactly one Idempotency-Key. Preserve the complete original variant and key on retry. Static input validates its exact matching issuer without fetching metadata. With mode discovery, deployment configuration supplies the approved issuer and discovery source; the request cannot override them or supply endpoints. Organization and stable command/provider identities are native server-owned. Domains remain pending verification requirements. Flat mapping claims confer no roles or privileges. Returns only the safe disabled v1 projection, exact pending count and original committed receipt. Denied, unknown and reconciliation outcomes disclose no success projection."
		invalid = json.RawMessage(`{"description":"Invalid, duplicate, unsupported, mixed or out-of-bound registration input."}`)
	}
	definition, err := json.Marshal(map[string]any{
		"operationId": providerRegisterOIDCOperation,
		"summary":     summary,
		"description": description,
		"security":    json.RawMessage(`[{"SSOProviderRegisterOIDCSession":[],"SSOProviderRegisterOIDCCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed disabled provider; domain verification remains pending.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": invalid,
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization or native authorization denied."}`),
			"409": json.RawMessage(`{"description":"Conflicting original keyed request or provider registration."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority unavailable or outcome unresolved; no success projection."}`),
		},
	})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	cookie, err := json.Marshal(map[string]string{"type": "apiKey", "in": "cookie", "name": cookieName})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "SSOProviderRegisterOIDCSession", Definition: cookie}, {Name: "SSOProviderRegisterOIDCCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)}}}
}
