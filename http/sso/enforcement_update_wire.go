package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func enforcementUpdateWire(cookieName string) *identityhttp.WireOperation {
	const version = `{"type":"integer","minimum":1,"maximum":18446744073709551614,"description":"In required mode at most 18446744073709551613, leaving a successor revision for a later disable."}`
	const domains = `{"type":"array","minItems":1,"maxItems":128,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":253,"description":"Exact canonical lowercase ASCII DNS name; each routes to the one provider enabled for it."}}`
	const exclusion = `{"type":"object","additionalProperties":false,"required":["userID","policyVersion","factorID","enrollmentVersion","factorAuthorityVersion"],"properties":{"userID":` + directoryWireProvider + `,"policyVersion":` + directoryWireVersion + `,"factorID":{"type":"string","minLength":22,"maxLength":22},"enrollmentVersion":` + directoryWireVersion + `,"factorAuthorityVersion":` + directoryWireVersion + `}}`
	const body = `{"type":"object","additionalProperties":false,"required":["organizationID","expectedVersion","mode","verifiedDomains","recoveryExclusions"],"properties":{"organizationID":` + directoryWireProvider + `,"expectedVersion":` + version + `,"mode":{"type":"string","enum":["required","disabled"]},"verifiedDomains":` + domains + `,"recoveryExclusions":{"type":"array","maxItems":32,"items":` + exclusion + `,"description":"Declared, never trusted: must equal the set native activation derives (the administrator's own recovery exclusion for the successor revision) or, when disabling, be empty; any difference is a conflict."}}}`
	const result = `{"type":"object","additionalProperties":false,"required":["policyVersion","mode","verifiedDomains","completion"],"properties":{"policyVersion":` + directoryWireVersion + `,"mode":{"type":"string","enum":["required","disabled"]},"verifiedDomains":` + domains + `,"completion":` + directoryWireCompletion + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": enforcementUpdateOperation,
		"summary":     "Update one organization's SSO enforcement policy (v1)",
		"description": "v1 identity.sso.enforcement.update for a browser. Requires the original same-origin session cookie and synchronizer, fresh native org:sso-enforce authority, the shared admin quota and exactly one Idempotency-Key; the key maps to the server-owned command identity, so the same key and request replay the original completion and the same key with another request conflicts. No caller command ID is accepted. Organization must match the native owner's trusted scope. Required mode routes every verified domain to the one provider enabled for it and checks each route's sign-in path inside the transaction (lockout safety); disabled mode must name exactly the current revision's recorded domains. Declared domains and recovery exclusions must equal the native derived sets; every difference is the same conflict. Unknown or reconciliation outcomes disclose no policy projection. The deployment request limits apply: a full 128-domain request with 32 exclusions needs about 330 fields and 48 KiB.",
		"security":    json.RawMessage(`[{"SSOEnforcementUpdateSession":[],"SSOEnforcementUpdateCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed successor policy projection; no recovery capability is issued.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid, unsupported or noncanonical policy profile."}`),
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization, fresh native authorization or lockout safety denied."}`),
			"409": json.RawMessage(`{"description":"Original request conflict, policy state or stale expected version."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority unavailable or outcome unresolved; no policy projection."}`),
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
		{Name: "SSOEnforcementUpdateSession", Definition: cookie},
		{Name: "SSOEnforcementUpdateCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
