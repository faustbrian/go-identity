package ssohttp

import (
	"encoding/json"
	"fmt"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerEnableWire(cookieName, protocol string) *identityhttp.WireOperation {
	const body = `{"type":"object","additionalProperties":false,"required":["providerID","expectedVersion","domain"],"properties":{"providerID":` + directoryWireProvider + `,"expectedVersion":{"type":"integer","minimum":1,"maximum":18446744073709551614},"domain":{"type":"string","minLength":1,"maxLength":253,"description":"Exact canonical ASCII domain under the native organization policy; never normalized by this operation."}}}`
	const result = `{"type":"object","additionalProperties":false,"required":["providerID","version","enabled","completion"],"properties":{"providerID":` + directoryWireProvider + `,"version":` + directoryWireVersion + `,"enabled":{"const":true},"completion":` + directoryWireCompletion + `}}`
	profile := "OIDC"
	if protocol == "oauth2" {
		profile = "OAuth2"
	} else if protocol == "saml" {
		profile = "SAML"
	}
	definition, err := json.Marshal(map[string]any{
		"operationId": providerEnableOperation,
		"summary":     fmt.Sprintf("Enable one exact disabled static %s provider version", profile),
		"description": fmt.Sprintf("Requires original same-origin current primary session cookie, separate synchronizer, fresh native org:sso-write authority, shared admin quota and exactly one Idempotency-Key. Preserve the exact providerID, expectedVersion, canonical domain and key on retry. Organization and static %s protocol remain trusted native-owner configuration. The native owner resolves real organization-owned domain and credential readiness and retains original checkpoints through its existing keyed preparation; no caller checkpoint, credential, command, organization or protocol override is accepted. Returns only the exact committed successor and safe receipt. Denied, unknown and reconciliation outcomes disclose no success projection. This operation adds no registration, discovery, rotation, enforcement or sign-in flow.", profile),
		"security":    json.RawMessage(`[{"SSOProviderEnableSession":[],"SSOProviderEnableCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed safe static ` + profile + ` enablement projection.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid or unsupported request."}`),
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization or fresh native authority denied."}`),
			"409": json.RawMessage(`{"description":"Original request conflict, provider state, stale expected version or native readiness denial."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority or readiness unavailable, or outcome unresolved; no success projection."}`),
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
		{Name: "SSOProviderEnableSession", Definition: cookie},
		{Name: "SSOProviderEnableCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
