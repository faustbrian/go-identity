package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func bearerIssueWire(transport session.BearerTransport) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	expiry := map[string]any{"type": "string", "format": "date-time"}
	bearer := map[string]any{"type": "string", "minLength": 43, "maxLength": 86, "pattern": "^[A-Za-z0-9_-]+$"}
	success := map[string]any{"description": "Newly acknowledged one-use native commit. Only this delivery can reveal the original session bearer; no cookie is emitted."}
	if transport == session.BearerTransportBody {
		success["content"] = content(object([]string{"token_type", "access_token", "expires_at"}, map[string]any{
			"token_type": map[string]any{"const": "Bearer"}, "access_token": bearer, "expires_at": expiry,
		}))
	} else {
		success["description"] = "Newly acknowledged one-use native commit, no response body. The two exact bearer headers are the only credential delivery; root CORS exposes them only for this selected profile."
		success["headers"] = map[string]any{
			bearerIssueTokenHeader:  map[string]any{"required": true, "schema": bearer},
			bearerIssueExpiryHeader: map[string]any{"required": true, "schema": expiry},
		}
	}
	failure := content(object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{
		"invalid_request", "origin_denied", "issuance_denied", "not_found", "method_not_allowed", "misdirected_request", "https_required", "rate_limited", "unavailable", "outcome_unknown",
	}}}))
	responses := map[string]any{"200": success}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted no-store failure without bearer, continuation or cookies. Unknown requires native reconciliation; HTTP never retries or recovers secret output.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}
	responses["408"] = map[string]any{"description": "Canceled during shared origin admission, without credentials.", "content": map[string]any{"text/plain": originFailure}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[1-9][0-9]*$"}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": bearerIssueOperation,
		"description": "Present exactly one authorized continuation at its exact bound HTTPS Origin. The native owner verifies every authorization and source binding and atomically reserves/applies/finalizes it. Ambient cookies are ignored. Authorization, request keys, transport/tenant/subject overrides, query/form/trailer alternatives and automatic retries are forbidden. All responses are no-store.",
		"security":    []any{},
		"parameters":  []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "maxLength": 2048}, "description": "Exactly one configured canonical HTTPS Origin. No Referer fallback or normalization; runtime allowlists are not exported."}},
		"requestBody": map[string]any{"required": true, "content": content(object([]string{"continuation"}, map[string]any{
			"continuation": map[string]any{"type": "string", "minLength": 32, "maxLength": 4096, "pattern": "^[!-~]{32,4096}$", "description": "Already possessed opaque continuation, not a session bearer. Parsing grants no authority."},
		}))},
		"responses": responses,
	})
	return &identityhttp.WireOperation{Definition: definition}
}
