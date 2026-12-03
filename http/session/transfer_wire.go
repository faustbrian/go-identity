package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func transferWire(operation, cookie string, generate bool, proofLimit int) *identityhttp.WireOperation {
	identifier := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	proof := map[string]any{"type": "string", "minLength": 1, "maxLength": proofLimit}
	content := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}}}
	}
	parameter := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	parameters := []any{
		parameter("Origin", map[string]any{"type": "string", "maxLength": 2048, "description": "Exact configured HTTPS origin. Runtime trust values are not exported."}),
		parameter("Idempotency-Key", map[string]any{"type": "string", "minLength": 1, "maxLength": 256}),
	}
	request := map[string]any{"flowID": identifier}
	required := []string{"flowID"}
	result := map[string]any{"commitOutcome": map[string]any{"const": "committed"}, "commandID": identifier}
	schemeName := "SessionTransferTargetFlow"
	description := "Redeem at the configured target with its original flow cookie and the separately delivered proof. A newly acknowledged commit returns the child bearer in JSON; retries return metadata only. No cookie, redirect or ordinary session fallback."
	if generate {
		schemeName = "SessionTransferSourceCookie"
		description = "Generate for a previously opened target flow. Requires the source browser cookie and stored session synchronizer at the configured source HTTPS origin. A newly acknowledged commit returns a proof; retries return metadata only. No cookie or redirect."
		parameters = append(parameters, parameter("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}))
		result["proof"] = proof
		result["expiresAt"] = map[string]any{"type": "string", "format": "date-time"}
	} else {
		required = append(required, "proof")
		request["proof"] = proof
		result["token"] = map[string]any{"type": "string", "minLength": 43, "maxLength": 86}
	}
	responses := map[string]any{"200": map[string]any{"description": "Committed outcome. Only the first acknowledged commit may include credentials.", "content": content([]string{"commitOutcome", "commandID"}, result)}}
	failure := content([]string{"commitOutcome", "error"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}},
		"commandID":     identifier,
		"error":         map[string]any{"type": "string"},
	})
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted outcome without proof, bearer or cookies.", "content": failure}
	}
	// The shared router may reject cross-origin traffic before the selected
	// operation. That fixed plaintext response is not a JSON outcome.
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	for _, status := range []string{"403", "408"} {
		if status == "403" {
			responses[status] = map[string]any{"description": "Origin or transfer denied without credentials.", "content": map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}}
		} else {
			responses[status] = map[string]any{"description": "Cancellation during shared origin admission.", "content": map[string]any{"text/plain": originFailure}}
		}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation, "description": description, "parameters": parameters,
		"security":    []any{map[string]any{schemeName: []string{}}},
		"requestBody": map[string]any{"required": true, "content": content(required, request)}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
