package apikeyhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func verificationWire() *identityhttp.WireOperation {
	text := func(maximum int) any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	permissionItems := text(128)
	permissions := map[string]any{"type": "array", "maxItems": 64, "items": permissionItems, "description": "At most 64 native permission strings, each 1..128 UTF-8 bytes excluding U+0000 through U+0020 and DEL under the native grammar. Bytewise sorted and deduplicated without changing case or bytes before native verification. Empty requests no permissions."}
	request := object([]string{"requiredPermissions"}, map[string]any{"requiredPermissions": permissions})
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	owner := map[string]any{"oneOf": []any{
		object([]string{"kind", "version", "userID"}, map[string]any{"kind": map[string]any{"const": "user"}, "version": version, "userID": text(128)}),
		object([]string{"kind", "version", "organizationID"}, map[string]any{"kind": map[string]any{"const": "organization"}, "version": version, "organizationID": text(128)}),
	}}
	grant := map[string]any{"type": "array", "maxItems": 64, "uniqueItems": true, "items": permissionItems, "description": "Current native narrowed permission grant; not a new credential or future authorization proof."}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	principal := object([]string{"keyID", "tenantID", "owner", "permissions", "verifiedAt", "validUntil"}, map[string]any{"keyID": text(128), "tenantID": text(128), "owner": owner, "permissions": grant, "verifiedAt": timestamp, "validUntil": timestamp})
	response := object([]string{"valid", "principal", "quota"}, map[string]any{"valid": map[string]any{"const": true}, "principal": principal, "quota": map[string]any{"type": "null", "description": "The selected unlimited profile performs zero quota debit; no finite balance is inferred."}})
	errors := map[string]string{"400": "invalid_request", "401": "invalid_key", "404": "not_found", "405": "method_not_allowed", "421": "misdirected_request", "410": "retry_horizon_expired", "429": "rate_limited", "503": "unavailable"}
	responses := map[string]any{"200": map[string]any{"description": "Copied original native verification observation; never a bearer, human login, durable session, recovery scope or quota debit.", "content": map[string]any{"application/json": map[string]any{"schema": response}}}}
	for status, code := range errors {
		schema := object([]string{"valid", "error"}, map[string]any{"valid": map[string]any{"const": false}, "error": map[string]any{"const": code}})
		responses[status] = map[string]any{"description": "Bounded redacted no-store denial; no principal or secret.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	attempt := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	unknown := object([]string{"valid", "error", "attemptID"}, map[string]any{"valid": map[string]any{"const": false}, "error": map[string]any{"const": "verification_outcome_unknown"}, "attemptID": attempt})
	unavailable := object([]string{"valid", "error"}, map[string]any{"valid": map[string]any{"const": false}, "error": map[string]any{"const": "unavailable"}})
	responses["503"] = map[string]any{"description": "Unavailable, or a matching native unknown verification outcome retaining only the original server-owned attemptID. This grants no authority, implies no quota debit and does not authorize an automatic retry or a replacement attempt. No recovery endpoint or scope is selected.", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{unavailable, unknown}}}}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}, "description": "Known shared auth-rate denial, whole ceiling seconds between 1 and 3600. No automatic retry."}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": verificationOperation,
		"description": "Explicit opt-in API-key verification, separate from request-header authentication and all management/session routes. One strict Authorization Bearer supplies only a modern canonical idk_ API key. Exact HTTPS deployment host selects the tenant; trusted startup configuration selects the native active modern Narrow unlimited uncached profile. Closed JSON supplies only requiredPermissions. Shared rate.auth IP20/10m admission precedes one server-generated original native VerifyAndConsume call with zero quota debit. Native current owner, tenant, configuration and permission authority are mandatory; timestamps preserve the original freshness. Invalid keys and denied authority share one response. Idempotency-Key, query/body credentials, profile/candidate/debit/attempt overrides, legacy, finite quota and cache profiles are forbidden. No session, cookie, secret, digest or recovery scope is issued or redisclosed, and no retry or reconciliation is performed.",
		"security":    []any{map[string]any{"APIKeyVerificationBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}},
		"responses":   responses,
	})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "APIKeyVerificationBearer", Definition: []byte(`{"type":"http","scheme":"bearer","bearerFormat":"modern native idk_ API key","description":"Exactly one Authorization Bearer API key. Cookies never supply authority and no session credential is accepted."}`)}}}
}
