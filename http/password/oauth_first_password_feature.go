package passwordhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewOAuthFirstPasswordFeature explicitly selects only the original OAuth-cookie
// first-password operation and its closed wire contract. Omission exposes no
// route or metadata. Construction performs no IO; missing native owners or
// incompatible canonical policy return no partial feature. This exclusive
// identity/password contribution must not be co-selected with the Email OTP
// first-password feature or another contribution under the same owner.
func NewOAuthFirstPasswordFeature(c OAuthFirstPasswordConfig) (identityhttp.Feature, error) {
	return NewOAuthFirstPasswordFeatureWithMiddleware(c, nil)
}

// NewOAuthFirstPasswordFeatureWithMiddleware retains the handler's typed bounded
// stages and original custody. Hooks cannot replace input, renew evidence or
// grant authority. The native owner retains signature verification, current
// authority, HIBP, atomic proof consumption, password creation and recovery.
func NewOAuthFirstPasswordFeatureWithMiddleware(c OAuthFirstPasswordConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	h, err := NewOAuthFirstPasswordHandlerWithMiddleware(c, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/password", OperationID: "identity.password.set", Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = oauthFirstPasswordWire(c)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: []identityhttp.OperationDescriptor{op}})
}

// Reuse the metadata-only first-password response contract, not the OTP request
// or credential source. All maps are request-independent detached wire data.
func oauthFirstPasswordWire(c OAuthFirstPasswordConfig) *identityhttp.WireOperation {
	wire := firstPasswordWire(FirstPasswordConfig{Network: c.Network})
	definition := make(map[string]any)
	_ = json.Unmarshal(wire.Definition, &definition)
	definition["description"] = "Exclusive original single-factor OAuth-cookie first-password profile, not Email OTP, reset/admin or generic proof dispatch. Closed bounded JSON accepts only the original opaque proofID and newPassword. Exactly one original Idempotency-Key, configured secure session cookie, X-CSRF-Token and exact trusted HTTPS Origin are required; Authorization, Referer fallback and body/query/trailer credential alternatives deny. The original primary session supplies tenant and user; the trusted lookup supplies original signed metadata without renewing it. Native ownership verifies signature, freshness, current provider/session/factor authority, origin/CSRF, HIBP and password policy, consuming the original proof atomically with version-one password creation. No retry, session issuance/mutation or separate transport recovery is performed. Only error-free known commitment reports set=true; ambiguity retains original metadata. Deployment origins and runtime custody are not exported."
	definition["security"] = []any{map[string]any{"FirstPasswordOAuthCookie": []string{}}}
	parameters := definition["parameters"].([]any)
	definition["parameters"] = append(parameters,
		map[string]any{"name": "Origin", "in": "header", "required": true, "description": "Exact trusted HTTPS origin; no Referer fallback. Deployment values are not exported.", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}},
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "description": "Original canonical 32-byte session synchronizer, verified by the native owner under current primary fences. No independent token-age promise.", "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}},
	)
	request := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"proofID", "newPassword"}, "properties": map[string]any{
		"proofID":     map[string]any{"type": "string", "pattern": "^[!-~]{22,128}$", "writeOnly": true},
		"newPassword": map[string]any{"type": "string", "minLength": 1, "maxLength": min(c.Network.Limits.MaximumDecodedBytes, uint64(1<<20)), "writeOnly": true},
	}}
	definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}}
	// This handler's local origin/synchronizer denial happens before invocation;
	// it cannot carry a command or change the shared durability-result schema.
	responses := definition["responses"].(map[string]any)
	content := responses["403"].(map[string]any)["content"].(map[string]any)
	jsonResponse := content["application/json"].(map[string]any)
	jsonResponse["schema"] = map[string]any{"oneOf": []any{jsonResponse["schema"], map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"set", "commitOutcome", "error"}, "properties": map[string]any{
			"set": map[string]any{"const": false}, "commitOutcome": map[string]any{"const": "none"}, "error": map[string]any{"const": "origin_or_csrf_denied"},
		},
	}}}
	wire.Definition, _ = json.Marshal(definition)
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Exactly one original configured secure session cookie; bearer alternatives deny. Exact Origin and the original stored synchronizer are independently required."})
	wire.SecuritySchemes = []identityhttp.WireComponent{{Name: "FirstPasswordOAuthCookie", Definition: scheme}}
	return wire
}
