package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func auditLegalHoldWire(op AuditLegalHoldOperation, cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	instant := func(description string) map[string]any {
		return map[string]any{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,6})?Z$", "description": description}
	}
	code := func(description string) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "writeOnly": true, "description": description}
	}
	properties := map[string]any{
		"holdID":    map[string]any{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", "description": "Stable caller-chosen hold identifier inside the mapped tenant."},
		"authority": code("Native-allowlisted legal authority code. Never returned."),
		"reason":    code("Native-allowlisted reason code. Never returned."),
	}
	required := []string{"holdID", "authority", "reason"}
	if op != AuditLegalHoldCreate {
		properties["expectedVersion"] = map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(18446744073709551614), "description": "The active hold version this command replaces or releases. No fraction or exponent."}
		required = append(required, "expectedVersion")
	}
	if op != AuditLegalHoldRelease {
		list := func(maximum int, description string) map[string]any {
			return map[string]any{"type": "array", "minItems": 1, "maxItems": maximum, "uniqueItems": true, "items": text(1024), "description": description}
		}
		properties["recordIDs"] = list(100, "Exact protected audit record IDs. Set either recordIDs or the recording window, not both.")
		properties["recordedFrom"] = instant("Inclusive start of the protected recording window, with recordedBefore.")
		properties["recordedBefore"] = instant("Exclusive end of the protected recording window, after recordedFrom.")
		properties["actions"] = list(32, "Optional audit actions narrowing a recording window.")
		properties["expiresAt"] = instant("Optional future instant when protection ends. An expired hold stops protecting records only when retention next checks it.")
	}
	success := object([]string{"holdID", "holdVersion", "auditID"}, map[string]any{
		"holdID":      map[string]any{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},
		"holdVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(18446744073709551615), "description": "Exactly expectedVersion + 1 (1 for create) from the original committed native receipt."},
		"auditID":     map[string]any{"type": "string", "pattern": "^([A-Za-z0-9_-]{21}[AQgw]|[0-9a-f]{32})$", "description": "Canonical nonzero 128-bit native protected audit identifier."},
	})
	failure := object([]string{"error"}, map[string]any{
		"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}},
	})
	responses := map[string]any{"200": map[string]any{"description": "Genuine committed hold revision and protected audit, including an exact replay. No cookie or CSRF issuance.", "content": content(success)}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted non-success without hold projection, secret input, backend diagnostics or cookie mutation. Unknown outcomes never become success.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{
		"description": "Shared audited rate.admin delay of 1..60 whole seconds.", "schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"},
	}}
	header := func(name string, schema any, description string) map[string]any {
		return map[string]any{"in": "header", "name": name, "required": true, "schema": schema, "description": description}
	}
	parameters := []any{
		header("Origin", text(2048), "Exactly one explicit trusted HTTPS Origin matching the mapped request origin. No Referer fallback."),
		header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "Exactly one canonical original stored-session synchronizer token."),
	}
	description := "Explicit opt-in exact POST on the mapped HTTPS tenant for a fresh privacy administrator. Only the original ordinary administrator cookie and stored-session synchronizer supply custody. Authorization, alternate credentials, query, trailers and unknown fields deny. Native authentication, policy and code allowlisting precede shared audited rate.admin admission and mutation. Responses are no-store and nosniff."
	if op.keyed() {
		parameters = append(parameters, header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}, "Exactly one opaque case-sensitive request key."))
	} else {
		description += " Release carries no Idempotency-Key: repeating it for the same version replays the original receipt."
	}
	// Component names are unique per operation in a combined document.
	schemeName := map[AuditLegalHoldOperation]string{AuditLegalHoldCreate: "AuditLegalHoldCreateCookie", AuditLegalHoldUpdate: "AuditLegalHoldUpdateCookie", AuditLegalHoldRelease: "AuditLegalHoldReleaseCookie"}[op]
	definition, _ := json.Marshal(map[string]any{
		"operationId": string(op), "description": description,
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters":  parameters,
		"requestBody": map[string]any{"required": true, "content": content(object(required, properties))}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required singleton original ordinary administrator session cookie."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
