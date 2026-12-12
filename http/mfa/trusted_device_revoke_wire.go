package mfahttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func trustedDeviceRevokeWire(c TrustedDeviceRevokeConfig) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	propagation := object([]string{"status", "authorityVersion"}, map[string]any{
		"status":           map[string]any{"type": "string", "enum": []string{"pending", "completed"}},
		"authorityVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)},
	})
	revocation := object([]string{"revokedCount", "propagation"}, map[string]any{
		"revokedCount": map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
		"propagation":  propagation,
	})
	committed := object([]string{"revoked", "commitOutcome", "commandID", "revocation"}, map[string]any{
		"revoked": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}, "commandID": id, "revocation": revocation,
	})
	noop := object([]string{"revoked", "commitOutcome", "commandID"}, map[string]any{
		"revoked": map[string]any{"const": false}, "commitOutcome": map[string]any{"const": "not_committed"}, "commandID": id,
	})
	failure := object([]string{"revoked", "commitOutcome", "error"}, map[string]any{
		"revoked":       map[string]any{"const": false},
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}},
		"commandID":     id,
		"error":         map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "origin_or_csrf_denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "conflict", "in_progress", "unavailable"}},
	})
	response := func(schema any) any {
		return map[string]any{"description": "No-store original outcome. No credential, session revocation or successor command. Counts and authority versions are withheld outside an error-free validated commit; absence never implies rollback.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(map[string]any{"oneOf": []any{committed, noop}})}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	for _, status := range []string{"409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": "identity.mfa.trusted-device-revoke",
		"description": "Explicit cookie-only one/all self trusted-device revocation using original signed active-factor proof. Omit deviceID to select all owned devices; null and empty are invalid. Exact HTTPS Origin and native synchronizer are required. Stable commandID/proofID and unchanged original proof timestamps precede shared original-command quotas. Native authority owns final freshness, policy, proof use, device invalidation and audit. Exact retries require a current live session and original signed proof within its unchanged freshness window. They may return historical count and truthful pending/completed propagation. Expired evidence uses explicit native recovery, not renewal. No tenant/user/admin/freshness/purpose override, Authorization, Idempotency-Key, request idempotency key, query, trailer or automatic retry. Device revocation does not imply session revocation.",
		"security":    []any{map[string]any{"MFATrustedDeviceRevokeSession": []string{}}},
		"parameters": []any{
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "enum": c.TrustedOrigins}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 43, "maxLength": 43}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object([]string{"commandID", "proofID"}, map[string]any{"commandID": id, "proofID": id, "deviceID": id})}}},
		"responses":   responses,
	})
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Actual current session bound to the original action proof. No session is issued or revoked by this transport."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "MFATrustedDeviceRevokeSession", Definition: scheme}}}
}
