package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerRegisterOAuthWire(cookieName string) *identityhttp.WireOperation {
	const endpoint = `{"type":"string","minLength":1,"maxLength":2048,"pattern":"^https://","description":"Exact static HTTPS URL without user information, query, or fragment. Registration never fetches it."}`
	const proof = `{"type":"object","additionalProperties":false,"required":["version","issuer","subjectKind","emailVerification"],"properties":{"version":` + directoryWireVersion + `,"issuer":` + endpoint + `,"subjectKind":{"enum":["string","positive-integer"]},"emailVerification":{"enum":["unverified","boolean-claim"]}}}`
	const claim = `{"type":"string","maxLength":128,"pattern":"^[!-~]*$"}`
	const mapping = `{"type":"object","additionalProperties":false,"required":["version","subjectClaim"],"properties":{"version":` + directoryWireVersion + `,"subjectClaim":` + directoryWireProvider + `,"emailClaim":` + claim + `,"verifiedEmailClaim":` + claim + `,"displayNameClaim":` + claim + `}}`
	const domains = `{"type":"array","minItems":1,"maxItems":128,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":253,"description":"Exact canonical ASCII domain; a pending requirement, not proof of ownership."}}`
	const body = `{"type":"object","additionalProperties":false,"required":["authorizationEndpoint","tokenEndpoint","identityEndpoint","identityProofPolicy","domains","mapping"],"properties":{"authorizationEndpoint":` + endpoint + `,"tokenEndpoint":` + endpoint + `,"identityEndpoint":` + endpoint + `,"revocationEndpoint":` + endpoint + `,"identityProofPolicy":` + proof + `,"domains":` + domains + `,"mapping":` + mapping + `}}`
	const result = `{"type":"object","additionalProperties":false,"required":["providerID","version","enabled","mappingVersion","verificationRequirementCount","completion"],"properties":{"providerID":` + directoryWireProvider + `,"version":{"const":1},"enabled":{"const":false},"mappingVersion":` + directoryWireVersion + `,"verificationRequirementCount":{"type":"integer","minimum":1,"maximum":128},"completion":` + directoryWireCompletion + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": providerRegisterOAuthOperation,
		"summary":     "Register one disabled static OAuth2 provider in the trusted organization",
		"description": "Requires the original same-origin primary session cookie, separate synchronizer, current native org:sso-write authority, shared admin quota and exactly one Idempotency-Key. Preserve the complete original input and key on retry. The identity endpoint is distinct from authorization and token exchange; an access token alone cannot establish identity. The email proof policy constrains the mapped claims. Native registration stores pending domain requirements and returns only safe disabled v1 metadata and the committed receipt. No endpoint fetching, credential, discovery, enablement, domain proof or sign-in is performed. Denied and unresolved outcomes disclose no success projection.",
		"security":    json.RawMessage(`[{"SSOProviderRegisterOAuthSession":[],"SSOProviderRegisterOAuthCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed disabled provider; domain verification remains pending.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid, duplicate, unsupported or out-of-bound static input."}`),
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
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{
		{Name: "SSOProviderRegisterOAuthSession", Definition: cookie},
		{Name: "SSOProviderRegisterOAuthCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
