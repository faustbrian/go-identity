package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func enforcementUpdateWire(cookieName string) *identityhttp.WireOperation {
	const version = `{"type":"integer","minimum":1,"maximum":18446744073709551614}`
	const activationVersion = `{"type":"integer","minimum":1,"maximum":18446744073709551613,"description":"Leaves a successor revision available for later enforcement disablement."}`
	const required = `{"type":"object","additionalProperties":false,"required":["organizationID","expectedVersion","mode","providerID","domain"],"properties":{"organizationID":` + directoryWireProvider + `,"expectedVersion":` + activationVersion + `,"mode":{"const":"required"},"providerID":` + directoryWireProvider + `,"domain":{"type":"string","minLength":1,"maxLength":253,"description":"Exact canonical lowercase ASCII DNS name; a single native-verified OIDC route, not a URL, email, IP or suffix selector."}}}`
	const disabled = `{"type":"object","additionalProperties":false,"required":["organizationID","expectedVersion","mode","domain"],"properties":{"organizationID":` + directoryWireProvider + `,"expectedVersion":` + version + `,"mode":{"const":"disabled"},"domain":{"type":"string","minLength":1,"maxLength":253,"description":"Exact canonical lowercase ASCII DNS name recorded for the current required revision; a mismatch is a conflict."}}}`
	const body = `{"oneOf":[` + required + `,` + disabled + `]}`
	const result = `{"type":"object","additionalProperties":false,"required":["organizationID","version","mode","completion"],"properties":{"organizationID":` + directoryWireProvider + `,"version":` + directoryWireVersion + `,"mode":{"type":"string","enum":["required","disabled"]},"completion":` + directoryWireCompletion + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": enforcementUpdateOperation,
		"summary":     "Update one exact organization SSO enforcement revision",
		"description": "Requires original same-origin session cookie and synchronizer, fresh native org:sso-enforce authority, shared admin quota and exactly one Idempotency-Key. Preserve the complete original request and key on retry. Organization must match the native owner's trusted scope. Only disabled-to-required with one explicit verified OIDC provider/domain and required-to-disabled with no provider and the current revision's recorded domain are selected. Native activation derives and validates its recovery owner and TOTP factor from the original authenticated browser and verifies lockout safety. No client-selected recovery exclusions, factor proofs, policy authority, caller command ID, general policy editor or emergency recovery are accepted. Unsupported modes are invalid, never disabled defaults. Unknown or reconciliation outcomes disclose no policy projection.",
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
