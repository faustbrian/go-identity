package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerDeleteWire(cookieName string) *identityhttp.WireOperation {
	const body = `{"type":"object","additionalProperties":false,"required":["providerID","expectedVersion"],"properties":{"providerID":` + directoryWireProvider + `,"expectedVersion":{"type":"integer","minimum":1,"maximum":18446744073709551614}}}`
	const cascade = `{"type":"object","additionalProperties":false,"required":["cascadeID","generation","status","externalLimitations"],"properties":{"cascadeID":{"type":"string","minLength":22,"maxLength":22,"pattern":"^[A-Za-z0-9_-]{22}$","description":"Canonical nonzero 128-bit cascade identity; correlation only, not cleanup authority."},"generation":{"const":1},"status":{"const":"deletion-pending"},"externalLimitations":{"type":"array","maxItems":0,"items":false}}}`
	const result = `{"type":"object","additionalProperties":false,"required":["cascade"],"properties":{"cascade":` + cascade + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": providerDeleteOperation,
		"summary":     "Admit enterprise provider deletion and deny local authority",
		"description": "Requires original same-origin session cookie and synchronizer, current organization org:sso-write authority and shared admin quota. Repeat the original provider/version without an Idempotency-Key or caller command ID. The bound native owner alone admits or recovers the original nine-consumer cascade and denies local provider authority. Only its original generation-one deletion-pending projection is selected; this does not establish transaction, session, routing, organization, SCIM, authorization, token/credential, external or audit cleanup. Unknown outcomes disclose no cascade and require the same original request. Confirmed rollback does not authorize an HTTP retry command. No cascade worker, reconciliation operation, terminal cleanup, raw receipt or target payload is exposed.",
		"security":    json.RawMessage(`[{"SSOProviderDeleteSession":[],"SSOProviderDeleteCSRF":[]}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original admitted pending cascade; local denial is established, cleanup is not.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Malformed or unsupported request, including caller key, command or retry selector."}`),
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization or native authorization denied."}`),
			"409": json.RawMessage(`{"description":"Conflicting original request, provider state or stale expected version."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority unavailable or outcome unresolved; no cascade projection."}`),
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
		{Name: "SSOProviderDeleteSession", Definition: cookie},
		{Name: "SSOProviderDeleteCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
