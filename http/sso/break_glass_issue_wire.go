package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func breakGlassIssueWire(cookieName string) *identityhttp.WireOperation {
	const version = `{"type":"integer","minimum":1,"maximum":18446744073709551614,"description":"Expected native organization enforcement revision, not the administrative authorization policy version."}`
	const reason = `{"type":"string","minLength":1,"maxLength":1024,"description":"At most 1024 UTF-8 bytes, nonblank and free of Unicode control (Cc), format (Cf), line separator (Zl) and paragraph separator (Zp) characters; preserved exactly, including surrounding spaces. Protected input, never a public audit field."}`
	const recipient = `{"type":"string","minLength":1,"maxLength":128,"description":"Named recipient's identity user ID: 1..128 bytes of UTF-8 with no character at or below U+0020 and no DEL."}`
	const expiresAt = `{"type":"string","format":"date-time","minLength":20,"maxLength":20,"pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$","description":"Optional whole-second UTC RFC 3339 instant that shortens the grant; it must be after issuance and at most fifteen minutes after it, never clamped. Omit it for the full fifteen minutes."}`
	const body = `{"type":"object","additionalProperties":false,"required":["organizationID","policyVersion","recipient","reason"],"properties":{"organizationID":` + directoryWireProvider + `,"policyVersion":` + version + `,"recipient":` + recipient + `,"reason":` + reason + `,"expiresAt":` + expiresAt + `}}`
	const command = `"commandID":` + directoryWireID + `,"commitOutcome":{"const":"committed"},"auditID":{"type":"string","minLength":1,"maxLength":128,"description":"Optional original native audit event identifier; at most 128 UTF-8 bytes."}`
	const retained = `{"type":"object","additionalProperties":false,"required":["commandID","commitOutcome"],"properties":{` + command + `}}`
	const expiry = `{"type":"string","format":"date-time","minLength":20,"maxLength":20,"pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$","description":"Original native whole-second UTC grant expiry: the original grant expiry, at most fifteen minutes after issuance (the requested expiresAt when set), never renewed on retry."}`
	const capability = `{"type":"string","minLength":1,"maxLength":4096,"description":"Reveal-once native opaque capability text, transmitted without an additional encoding wrapper. Secret: never log, cache or include in subsequent issuance requests. Returned only for a fresh acknowledged native commit, never reconstructed on retry."}`
	const fresh = `{"type":"object","additionalProperties":false,"required":["commandID","commitOutcome","expiresAt","capability"],"properties":{` + command + `,"expiresAt":` + expiry + `,"capability":` + capability + `}}`
	const result = `{"oneOf":[` + retained + `,` + fresh + `]}`
	definition, err := json.Marshal(map[string]any{
		"operationId": "identity.sso.break-glass.issue",
		"summary":     "Issue one native reveal-once organization recovery capability",
		"description": "Explicit keyed browser profile for POST /v1/sso/break-glass/issue. Requires the original genuine password/TOTP session cookie, stored synchronizer, exact trusted origin, fresh organization owner plus org:sso-break-glass authority, shared admin quota and exactly one Idempotency-Key header. Tenant and actor derive only from trusted native custody; organizationID corroborates the native owner's scope. Preserve the complete original request and key on retry. Native issuance fixes one named recipient and exact organization/enforcement revision; the grant lasts at most fifteen minutes and an optional expiresAt may only shorten it. Clients cannot select credentials, command identity or authorization proofs. Only a fresh acknowledged commit reveals the original capability and expiry. A matching committed retry returns only original safe command metadata, without a capability or invented expiry. Conflict or in-progress returns 409; an unavailable dependency or unresolved original outcome returns 503 without credentials. The native operation emits only identity.sso.issue_break_glass; it neither consumes the capability, changes enforcement nor issues a session. The separately selected direct/rotate contract is not altered by this browser profile.",
		"security":    json.RawMessage(`[{"SSOBreakGlassIssueSession":[],"SSOBreakGlassIssueCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed native issuance; fresh acknowledged commit alone reveals the capability and original expiry. All responses are no-store.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Malformed or unsupported request after trusted-envelope admission, including a missing or invalid Idempotency-Key."}`),
			"403": json.RawMessage(`{"description":"Trusted network or credential envelope rejected, including duplicate sensitive headers; or original cookie, origin, stored CSRF, organization owner, fresh native permission or named recipient denied."}`),
			"409": json.RawMessage(`{"description":"Original request conflict, in-progress original issuance or stale enforcement revision; no credential."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current dependency unavailable or original outcome unresolved; no capability or expiry projection."}`),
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
		{Name: "SSOBreakGlassIssueSession", Definition: cookie},
		{Name: "SSOBreakGlassIssueCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
