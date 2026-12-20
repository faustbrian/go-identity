package passwordhttp

import (
	"encoding/json"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewAdminPasswordSetFeature constructs only the explicitly selected keyed
// administrative password operation. It performs no IO or implicit mounting.
// A host combining password operations must merge descriptors under the single
// identity/password owner rather than registering this owner twice.
func NewAdminPasswordSetFeature(c AdminPasswordSetConfig) (identityhttp.Feature, error) {
	h, err := NewAdminPasswordSetHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/password", OperationID: adminPasswordSetOperation, Handler: h,
		// Native original password proof expires at fifteen minutes. Its owned
		// MFA session and CSRF issuance cannot predate that proof (session record
		// invariants), conservatively bounding the original synchronizer too.
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: 15 * time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	cookie, _ := c.Cookie.DeletionAttributes()
	op.Wire = adminPasswordSetWire(cookie.Name, c.Network.Limits.MaximumDecodedBytes)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: []identityhttp.OperationDescriptor{op}})
}

func adminPasswordSetWire(cookie string, maximum uint64) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	command := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	outcomes := map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}
	revocation := object([]string{"status", "authorityVersion"}, map[string]any{"status": map[string]any{"const": "completed"}, "authorityVersion": map[string]any{"type": "integer", "minimum": 1}})
	success := object([]string{"commandID", "commitOutcome", "credentialVersion", "sessionRevocation"}, map[string]any{"commandID": command, "commitOutcome": map[string]any{"const": "committed"}, "credentialVersion": map[string]any{"type": "integer", "minimum": 2}, "sessionRevocation": revocation})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{"commandID": command, "commitOutcome": outcomes, "error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "not_found", "method_not_allowed", "conflict", "in_progress", "rate_limited", "unavailable"}}})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{"200": map[string]any{"description": "Known original commitment, including receipt-only exact retries; no password, cookie or fresh authority is issued.", "content": content(success)}}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without positive credential or revocation claims. Original metadata does not prove rollback or authorize automatic replay.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"}}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": adminPasswordSetOperation,
		"description": "Explicit non-forced administrative password replacement. Native fresh password/TOTP, stored CSRF and exact target authority are required on every call. Original key preparation freezes target predecessors; exact retries return only the original command receipt without rehashing, HIBP, counter charging or another session effect. The original Work replaces the password, revokes all target sessions and records required bounded reason/audit. ForceChange=true is rejected before effects until the separate forced-change profile is selected; this is not full forced-change support. No self-change, actor/tenant/version override, alternate credential channel or generic recovery route is selected. Responses are no-store/nosniff and never alter cookies.",
		"security":    []any{map[string]any{"AdminPasswordSetCookie": []string{}}},
		"parameters": []any{
			map[string]any{"in": "header", "name": "Idempotency-Key", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}, "description": "Exactly one original ASCII HTTP-token key; body/query/cookie/trailer alternatives deny."},
			map[string]any{"in": "header", "name": "Origin", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}},
			map[string]any{"in": "header", "name": "X-CSRF-Token", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		},
		"requestBody": map[string]any{"required": true, "content": content(object([]string{"userID", "newPassword", "forceChange", "sessionDisposition", "reason"}, map[string]any{
			"userID":             map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"},
			"newPassword":        map[string]any{"type": "string", "minLength": 1, "maxLength": min(maximum, uint64(1<<20)), "writeOnly": true},
			"forceChange":        map[string]any{"type": "boolean", "const": false},
			"sessionDisposition": map[string]any{"const": "revoke-all"},
			"reason":             map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "description": "Required immutable audit reason, at most 1024 UTF8 bytes; no normalization."},
		}))}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Exactly one original current password/TOTP administrator cookie, independently authenticated by native ownership; no impersonation child or bearer fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "AdminPasswordSetCookie", Definition: scheme}}}
}
