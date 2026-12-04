package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func auditRetentionPolicyUpdateWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	duration := map[string]any{
		"type": "integer", "minimum": 1, "maximum": int64(9223372036854775807),
		"description": "Exact positive base-10 integer nanoseconds, without quotes, exponent, fraction or normalization. Native policy owns permitted retention bounds; no unset/reset value is admitted.",
	}
	request := object([]string{"expectedPolicyVersion", "standardDuration", "protectedDuration", "reason", "effectiveBoundary"}, map[string]any{
		"expectedPolicyVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(18446744073709551614), "description": "Exact positive base-10 policy version with room for its single committed successor. No fraction or exponent."},
		"standardDuration":      duration, "protectedDuration": duration,
		"reason":            map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "writeOnly": true, "description": "Native-allowlisted UTF-8 reason code, at most 512 bytes and without whitespace or controls. Never returned."},
		"effectiveBoundary": map[string]any{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,6})?Z$", "description": "Required nonzero UTC instant in years 1..9999 with at most six fractional digits. Native policy owns the permitted effective boundary; transport never truncates precision."},
	})
	success := object([]string{"policyVersion", "auditID"}, map[string]any{
		"policyVersion": map[string]any{"type": "integer", "minimum": 2, "maximum": uint64(18446744073709551615), "description": "Exactly expectedPolicyVersion + 1 from the original committed native receipt."},
		"auditID":       map[string]any{"type": "string", "pattern": "^([A-Za-z0-9_-]{21}[AQgw]|[0-9a-f]{32})$", "description": "Canonical nonzero 128-bit native protected audit identifier, either unpadded base64url or lowercase hexadecimal. It is not proof the revision is already active."},
	})
	failure := object([]string{"error"}, map[string]any{
		"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}},
	})
	responses := map[string]any{"200": map[string]any{
		"description": "Genuine committed policy revision and protected audit, including exact keyed recovery. No claim that a scheduled revision is already active, no retroactive deletion and no cookie or CSRF issuance.", "content": content(success),
	}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted non-success without policy or audit projection, secret input, backend diagnostics or cookie mutation. Unknown outcomes never become success. No automatic replay.", "content": content(failure)}
	}
	// The shared CORS boundary can deny a foreign origin before leaf dispatch.
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{
		"description": "Shared audited rate.admin delay of 1..60 whole seconds. A retry hint never authorizes automatic replay.", "schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"},
	}}
	header := func(name string, schema any, description string) map[string]any {
		return map[string]any{"in": "header", "name": name, "required": true, "schema": schema, "description": description}
	}
	const schemeName = "AuditRetentionPolicyUpdateCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": auditRetentionPolicyUpdateOperation,
		"description": "Explicit opt-in exact POST on the mapped HTTPS tenant. Only the original ordinary administrator cookie and current stored-session synchronizer supply custody. An explicit trusted Origin must match that exact mapped origin, without Referer fallback. Authorization, alternate credentials, query, trailers, duplicate/unknown fields and caller tenant/actor overrides deny. Native fresh authentication, exact privacy-administrator policy and reason allowlisting precede synchronous shared audited rate.admin admission with the native-derived actor, then request-key work and mutation. No independent synchronizer-age claim, implicit registration or automatic retry is made. Responses are no-store and nosniff.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			header("Origin", text(2048), "Exactly one explicit trusted HTTPS Origin matching the mapped request origin. No Referer fallback."),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "Exactly one canonical original stored-session synchronizer token. Cookies and JSON never supply CSRF authority."),
			header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}, "Exactly one opaque case-sensitive request key, preserved without trimming. No query/body/cookie alternatives or response disclosure."),
		},
		"requestBody": map[string]any{"required": true, "content": content(request)}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required singleton original ordinary administrator session cookie; no impersonation, account-set credential or Authorization fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
