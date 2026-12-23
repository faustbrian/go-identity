package mfahttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewAdminMFARecoveryIssueFeature explicitly selects only this leaf. Callers
// selecting other MFA leaves must compose one identity/mfa feature through the
// primary-owned registrar; this constructor does not implicitly modify it.
func NewAdminMFARecoveryIssueFeature(c AdminMFARecoveryIssueConfig) (identityhttp.Feature, error) {
	h, err := NewAdminMFARecoveryIssueHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: adminRecoveryIssueOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = adminRecoveryIssueWire(c)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/mfa", Operations: []identityhttp.OperationDescriptor{op}})
}

func adminRecoveryIssueWire(c AdminMFARecoveryIssueConfig) *identityhttp.WireOperation {
	text := func(min, max int) any { return map[string]any{"type": "string", "minLength": min, "maxLength": max} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	positive := map[string]any{"type": "integer", "minimum": 1}
	properties := map[string]any{
		"commandID": id, "approvalReference": map[string]any{"type": "string", "pattern": "^mfa-recovery-issue-approval\\.v1\\.[A-Za-z0-9_-]{21}[AQgw]$", "writeOnly": true},
		"targetSubjectID": text(1, 128), "approverID": text(1, 128), "reason": map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "writeOnly": true},
		"resetCommandID": id, "resetFactorAuthorityVersion": map[string]any{"type": "integer", "minimum": 2}, "resetCascadeID": id, "resetCascadeGeneration": positive,
		"identifierKind": map[string]any{"type": "string", "enum": []string{"email", "phone"}}, "identifierID": text(1, 128), "identifierVersion": positive, "verificationVersion": positive,
	}
	required := []string{"commandID", "approvalReference", "targetSubjectID", "approverID", "reason", "resetCommandID", "resetFactorAuthorityVersion", "resetCascadeID", "resetCascadeGeneration", "identifierKind", "identifierID", "identifierVersion", "verificationVersion"}
	outcomes := map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}
	errors := map[string]any{"type": "string", "enum": []string{"invalid_request", "not_found", "method_not_allowed", "misdirected_request", "origin_or_csrf_denied", "denied", "unavailable", "conflict", "in_progress", "not_committed", "rate_limited", "unknown"}}
	success := object([]string{"queued", "requestCommandID", "commandID", "commitOutcome"}, map[string]any{"queued": map[string]any{"const": true}, "requestCommandID": id, "commandID": id, "commitOutcome": map[string]any{"const": "committed"}})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{"commitOutcome": outcomes, "requestCommandID": id, "commandID": id, "error": errors})
	response := func(schema any) any {
		return map[string]any{"description": "No-store native observation. A committed queue admission does not establish dispatch, receipt or an authenticated session.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"202", "400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	for _, status := range []string{"202", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	definition, _ := json.Marshal(map[string]any{"operationId": adminRecoveryIssueOperation, "description": "Explicit cookie-only administrator issuance after a committed reset and separately captured independent issuance approval. Client commandID is stable retry correlation, not native commandID. 202 means the outcome is unknown or still in progress: repeat with the same commandID and every original field. 503 means nothing committed: send again with a fresh commandID. Intentional rotation requires fresh commandID and fresh independent approval. No Idempotency-Key, Authorization, policy overrides, raw address or capability output. Native owner rechecks current authority and exact verified channel and fences predecessor supersession atomically.", "security": []any{map[string]any{"MFARecoveryAdministratorSession": []string{}}}, "parameters": []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "enum": c.TrustedOrigins}}, map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text(43, 43)}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object(required, properties)}}}, "responses": responses})
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Current administrator's own native session; no authority or session is issued by this operation."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "MFARecoveryAdministratorSession", Definition: scheme}}}
}
