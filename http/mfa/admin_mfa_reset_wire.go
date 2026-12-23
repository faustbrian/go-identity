package mfahttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewAdminMFAResetFeature explicitly selects only this leaf. Callers compose
// the returned feature with others; no other MFA operation is selected.
func NewAdminMFAResetFeature(c AdminMFAResetConfig) (identityhttp.Feature, error) {
	return NewFeature(FeatureConfig{AdminMFAReset: &c})
}

func adminMFAResetWire(c AdminMFAResetConfig) *identityhttp.WireOperation {
	text := func(min, max int) any { return map[string]any{"type": "string", "minLength": min, "maxLength": max} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	positive := map[string]any{"type": "integer", "minimum": 1}
	properties := map[string]any{
		"approvalReference": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "writeOnly": true},
		"targetSubjectID":   text(1, 128), "approverID": text(1, 128),
		"target":                   map[string]any{"type": "string", "enum": []string{"one", "all"}, "description": "one requires factorID; all forbids it."},
		"factorID":                 id,
		"expectedAuthorityVersion": positive,
		"reason":                   map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "writeOnly": true},
		"identifierKind":           map[string]any{"type": "string", "enum": []string{"email", "phone"}}, "identifierID": text(1, 128), "identifierVersion": positive, "verificationVersion": positive,
		"userAuthorityVersion": positive, "identifierAuthorityVersion": positive, "credentialAuthorityVersion": positive,
	}
	required := []string{"approvalReference", "targetSubjectID", "approverID", "target", "expectedAuthorityVersion", "reason", "identifierKind", "identifierID", "identifierVersion", "verificationVersion", "userAuthorityVersion", "identifierAuthorityVersion", "credentialAuthorityVersion"}
	outcomes := map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}
	errors := map[string]any{"type": "string", "enum": []string{"invalid_request", "not_found", "method_not_allowed", "misdirected_request", "origin_or_csrf_denied", "denied", "unavailable", "conflict", "in_progress", "not_committed", "rate_limited", "unknown"}}
	success := object([]string{"reset", "commandID", "commitOutcome", "authorityVersion"}, map[string]any{"reset": map[string]any{"const": true}, "commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "authorityVersion": map[string]any{"type": "integer", "minimum": 2}})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{"commitOutcome": outcomes, "commandID": id, "error": errors})
	response := func(schema any) any {
		return map[string]any{"description": "No-store native observation. A committed reset issues no recovery material or session.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"202", "400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	for _, status := range []string{"202", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	parameters := []any{
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "enum": c.TrustedOrigins}},
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text(43, 43)},
		map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "writeOnly": true}},
	}
	definition, _ := json.Marshal(map[string]any{"operationId": adminMFAResetOperation, "description": "Explicit cookie-only administrator reset of a target's MFA factors after a separately captured independent approval. Exactly one Idempotency-Key; a same-key retry returns the original outcome. 202 means the outcome is unknown or still in progress: repeat with the same key and every original field. 503 means nothing committed: send again with a new key. Atomically bumps factor authority, removes the selected factors, recovery codes, trusted devices and pending MFA proofs, starts the factor-reset cascade and revokes affected sessions. Issues no recovery material. No Authorization, policy overrides or secret output.", "security": []any{map[string]any{"MFAResetAdministratorSession": []string{}}}, "parameters": parameters, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object(required, properties)}}}, "responses": responses})
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Current administrator's own native session; no authority or session is issued by this operation."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "MFAResetAdministratorSession", Definition: scheme}}}
}
