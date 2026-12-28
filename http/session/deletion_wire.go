package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func deletionWireParts() (func(map[string]any, ...string) map[string]any, func(map[string]any) map[string]any, map[string]any) {
	object := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
	}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	return object, content, map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}
}

func deletionResponses(success map[string]any, successDescription, retry, unknownDescription string) map[string]any {
	object, content, id := deletionWireParts()
	refusal := object(map[string]any{"error": map[string]any{"type": "string"}}, "error")
	failure := content(refusal)
	unknown := object(map[string]any{"commitOutcome": map[string]any{"const": "unknown"}, "error": map[string]any{"const": "unavailable"}, "commandID": id}, "commitOutcome", "error")
	responses := map[string]any{
		"200": map[string]any{"description": successDescription, "content": content(success)},
	}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted no-store refusal.", "content": failure}
	}
	responses["503"] = map[string]any{
		"description": "Without commitOutcome, nothing was committed. " + retry + " With commitOutcome unknown: " + unknownDescription + " commandID appears only when it is the command bound to this request.",
		"content":     content(map[string]any{"oneOf": []any{refusal, unknown}}),
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	return responses
}

func deletionWire(operation, schemeName, cookie, description string, parameters []any, body map[string]any, responses map[string]any) *identityhttp.WireOperation {
	_, content, _ := deletionWireParts()
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation, "description": description, "parameters": parameters,
		"requestBody": map[string]any{"required": true, "content": content(body)}, "responses": responses,
		"security": []any{map[string]any{schemeName: []string{}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}

func deletionParameters(keyed bool) []any {
	parameters := []any{
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "maxLength": 2048}},
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
	}
	if keyed {
		parameters = append(parameters, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}})
	}
	return parameters
}

func deletionRequestWire(cookie string) *identityhttp.WireOperation {
	object, _, id := deletionWireParts()
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "pattern": "^[!-~]+$", "minLength": 1, "maxLength": maximum}
	}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	proof := object(map[string]any{"proofID": text(128), "purpose": map[string]any{"const": deletionProofPurpose}, "action": map[string]any{"const": deletionRequestOperation}, "audience": text(256), "issuedAt": timestamp, "expiresAt": timestamp},
		"proofID", "purpose", "action", "audience", "issuedAt", "expiresAt")
	proof["description"] = "The unchanged proof object POST /v1/password/verify returned for action identity.deletion.request. It only locates the original signed record, which must match it exactly; it grants no authority."
	body := object(map[string]any{"proof": proof}, "proof")
	success := object(map[string]any{
		"commandID": id, "commitOutcome": map[string]any{"const": "committed"},
		"confirmationToken": map[string]any{"type": "string", "minLength": 1, "maxLength": deletionTokenMaximum, "description": "One-use confirmation, present only in the response that issued it; a same-key replay omits it and no request reissues it."},
		"expiresAt":         map[string]any{"type": "string", "format": "date-time", "description": "Exclusive expiry of the confirmation, at most five minutes after issue."},
	}, "commandID", "commitOutcome", "expiresAt")
	requestResponses := deletionResponses(success, "Confirmation issued; the account is unchanged.", "Retry with a new Idempotency-Key.",
		"the outcome may have committed. Repeat the same request with the same Idempotency-Key before any new attempt.")
	requestResponses["409"].(map[string]any)["description"] = "Redacted no-store refusal; nothing changed and the password proof is not spent. Error conflict: the Idempotency-Key belongs to a different request, or a concurrent organization change conflicted; retry with a new key. Error sole_owner: the user is the only owner of an organization in some state; it needs another owner or a transfer first. Error ownership_unbounded: the user belongs to more organizations than the sole-owner check reads at once; it needs fewer memberships first. The same Idempotency-Key replays the same error."
	return deletionWire(deletionRequestOperation, "DeletionRequestCookie", cookie,
		"Fresh ordinary password-browser self-service deletion request. The original session cookie, exact HTTPS Origin, stored session CSRF synchronizer and one Idempotency-Key are required, with the proof from POST /v1/password/verify. It consumes that proof once and issues one one-use confirmation for this session; the account stays active until POST /v1/deletion/confirm. Passkey-only, provider-only and recovery profiles are not offered.",
		deletionParameters(true), body, requestResponses)
}

func deletionConfirmWire(cookie string) *identityhttp.WireOperation {
	object, _, id := deletionWireParts()
	body := object(map[string]any{"confirmationToken": map[string]any{"type": "string", "minLength": 1, "maxLength": deletionTokenMaximum, "writeOnly": true}}, "confirmationToken")
	success := object(map[string]any{
		"commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "status": map[string]any{"const": "deletion-pending"},
		"cascadeID": id, "generation": map[string]any{"const": 1},
	}, "commandID", "commitOutcome", "status", "cascadeID", "generation")
	responses := deletionResponses(success, "The account is suspended as deletion-pending and every deletion consumer starts pending; no erasure or terminal deletion is claimed. The session cookie is cleared.",
		"Nothing was used: the confirmation failed before it was reserved. Retry the same confirmation.",
		"the outcome may have committed and the confirmation stays reserved. Repeat the same confirmation to complete or observe it.")
	responses["403"].(map[string]any)["description"] = "Redacted no-store refusal. A refusal after the confirmation was reserved may have spent it: request deletion again."
	responses["409"].(map[string]any)["description"] = "Redacted no-store refusal; nothing changed and the confirmation is spent: request deletion again once the cause is gone. Error conflict: the confirmation was already spent or another command holds it, or a concurrent organization change conflicted. Error sole_owner: the user is the only owner of an organization in some state; it needs another owner or a transfer first. Error ownership_unbounded: the user belongs to more organizations than the sole-owner check reads at once; it needs fewer memberships first. Repeating the same confirmation answers the same error."
	responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Deletion of the session cookie.", "schema": map[string]any{"type": "string"}}}
	responses["401"].(map[string]any)["description"] = "Redacted no-store refusal. The session is not usable, so the session cookie is cleared."
	responses["401"].(map[string]any)["headers"] = responses["200"].(map[string]any)["headers"]
	return deletionWire(deletionConfirmOperation, "DeletionConfirmCookie", cookie,
		"Confirms the self-service deletion with the one-use confirmation, from the same original session with its stored CSRF synchronizer and exact HTTPS Origin. No Idempotency-Key is accepted.",
		deletionParameters(false), body, responses)
}
