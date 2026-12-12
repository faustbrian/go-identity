package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerDisableWire(cookieName string) *identityhttp.WireOperation {
	const body = `{"type":"object","additionalProperties":false,"required":["providerID","expectedVersion","reason","activeTransactionDisposition"],"properties":{"providerID":` + directoryWireProvider + `,"expectedVersion":{"type":"integer","minimum":1,"maximum":18446744073709551614},"reason":{"type":"string","minLength":1,"maxLength":1024,"description":"1..1024 UTF-8 bytes, nonblank and control-free; preserved exactly."},"activeTransactionDisposition":{"type":"string","enum":["drain","revoke"],"description":"Bound to the exact providerID and expectedVersion; not evidence of transaction cleanup."}}}`
	const result = `{"type":"object","additionalProperties":false,"required":["deleted","disabled","activeTransactionCount","completion"],"properties":{"deleted":{"type":"boolean"},"disabled":{"type":"boolean"},"activeTransactionCount":{"type":"integer","minimum":0,"maximum":1000000},"completion":` + directoryWireCompletion + `},"oneOf":[{"properties":{"deleted":{"const":false},"disabled":{"const":true}}},{"properties":{"deleted":{"const":true},"disabled":{"const":false}}}]}`
	definition, err := json.Marshal(map[string]any{
		"operationId": providerDisableOperation,
		"summary":     "Disable one exact enterprise provider version",
		"description": "Requires original same-origin session cookie and synchronizer, fresh organization org:sso-write authority and shared admin quota. Repeat the original provider, version, reason and disposition without an Idempotency-Key or caller command ID. Organization and protocol remain trusted native-owner configuration, not request selectors. Denies new starts and returns only the native bounded drain/revocation projection and safe committed receipt; activeTransactionCount does not establish completed cleanup. Unknown and reconciliation outcomes disclose no success projection. This operation does not enable, delete, reconfigure or rotate provider credentials.",
		"security":    json.RawMessage(`[{"SSOProviderDisableSession":[],"SSOProviderDisableCSRF":[]}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed native disablement projection; cleanup is not implied.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid or unsupported request, including caller key or command identity."}`),
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization or fresh native authorization denied."}`),
			"409": json.RawMessage(`{"description":"Conflicting original request, provider state or stale expected version."}`),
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
		{Name: "SSOProviderDisableSession", Definition: cookie},
		{Name: "SSOProviderDisableCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
