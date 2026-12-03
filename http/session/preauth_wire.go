package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func preAuthWire() *identityhttp.WireOperation {
	return preAuthWireProfile(false, false)
}

func preAuthWireProfile(device, bindBase bool, methods ...PreAuthMethod) *identityhttp.WireOperation {
	return preAuthWireProfileForPurpose(device, bindBase, session.PreAuthSessionIssuance, methods...)
}

func preAuthWireProfileForPurpose(device, bindBase bool, purpose session.PreAuthPurpose, methods ...PreAuthMethod) *identityhttp.WireOperation {
	return preAuthWireOptions(device, bindBase, false, purpose, methods...)
}

func preAuthWireOptions(device, bindBase, accounts bool, purpose session.PreAuthPurpose, methods ...PreAuthMethod) *identityhttp.WireOperation {
	text := func(max int) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": max} }
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	date := map[string]any{"type": "string", "format": "date-time"}
	fields := map[string]any{"issued": map[string]any{"const": false}, "commandID": text(22), "flowID": text(22), "issuedAt": date, "expiresAt": date,
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}},
		"error":         map[string]any{"type": "string", "enum": []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "conflict", "in_progress"}}}
	success := map[string]any{}
	for k, v := range fields {
		if k != "error" {
			success[k] = v
		}
	}
	success["issued"] = map[string]any{"const": true}
	success["commitOutcome"] = map[string]any{"const": "committed"}
	errorSchema := map[string]any{"oneOf": []any{
		object([]string{"error"}, map[string]any{"error": fields["error"]}),
		object([]string{"issued", "issuedAt", "expiresAt", "commitOutcome", "error"}, fields),
	}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "Credential-free original outcome. Cache-Control: no-store; X-Content-Type-Options: nosniff.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(object([]string{"issued", "commandID", "flowID", "issuedAt", "expiresAt", "commitOutcome"}, success))}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(errorSchema)
	}
	// Shared router origin admission runs before the session JSON guard; its
	// fixed plaintext denial must not be advertised as a JSON conversion.
	originContent := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = originContent
	responses["408"] = map[string]any{"description": "Cancellation during shared origin admission; no issuance or cookie delivery.", "content": map[string]any{"text/plain": originContent}}
	responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Original reveal-once __Host-identity_flow credential: Secure, HttpOnly, host-only, Path=/, Lax or Strict. Fresh error-free commitment only, never replay or recovery.", "schema": text(4096)}}
	for _, status := range []string{"409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Whole seconds; no automatic issuance retry.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	definition := map[string]any{"operationId": "identity.session.preauth-issue", "description": "Explicit original browser-flow initiation, not a user session. Exact HTTPS host-mapped tenant and configured Origin; no query, trailers, Authorization or Idempotency-Key. Ambient cookies confer no authority. Shared IP rate.auth admission precedes preparation. Fixed trusted action/callback/policy; five-minute original timeline. Each deliberate start is independent; unknown delivery never retries or renews. Native recovery is outcome-only.",
		"security": []any{}, "parameters": []any{map[string]any{"name": "Origin", "in": "header", "required": true, "description": "Exact configured HTTPS Origin; no Referer fallback. Runtime trust values are not exported.", "schema": text(2048)}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object([]string{}, map[string]any{"remember": map[string]any{"type": "boolean", "description": "Absent selects configured default; resolve once for eventual session. Null is invalid. Flow TTL remains five minutes."}})}}}, "responses": responses}
	if device {
		definition["description"] = definition["description"].(string) + " Selected non-authenticating browser-device profile: validate existing __Host-identity_device custody before preparation; absent custody is issued after IP admission and delivered only with successful original flow. Existing device expiry is never renewed. Malformed, duplicate, expired or scope-mismatched device cookies deny."
		responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)["description"] = "Separate Set-Cookie fields: original __Host-identity_flow, plus __Host-identity_device only when absent. Both Secure, HttpOnly, host-only, Path=/, Lax or Strict; device is bounded non-authenticating correlation, never session/MFA authority. Fresh error-free flow commitment only; no replay, error or recovery delivery. Existing device is not redelivered or renewed."
	}
	if accounts {
		definition["description"] = definition["description"].(string) + " The selected password flow validates any existing __Host-identity-account-set cookie against this tenant, origin and audience. With no existing custody it opens a pending, non-authorizing browser container with the fresh acknowledged flow, before any account enrollment. Other flow profiles are unchanged."
		header := responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)
		header["description"] = header["description"].(string) + " For the selected password flow only, a separate __Host-identity-account-set cookie is delivered when absent: Secure, HttpOnly, host-only, Path=/, SameSite=Strict, with no user or membership authority. Existing custody is never replaced or redelivered."
	}
	transferSelected := purpose == session.PreAuthSessionTransfer
	if len(methods) != 0 {
		names := make([]string, len(methods))
		for i, method := range methods {
			names[i] = method.Name
			transferSelected = transferSelected || method.Purpose == session.PreAuthSessionTransfer
		}
		schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		name := "Exact selected login-method name."
		if transferSelected {
			name = "Exact selected flow-profile name."
		}
		schema["properties"].(map[string]any)["method"] = map[string]any{"type": "string", "enum": names, "description": name + " Absent retains the default deployment profile. Selects a fixed issuer; cannot override action, callback, origin or policy."}
		definition["description"] = definition["description"].(string) + " Optional method selects only an explicitly configured fixed profile; unknown, null or empty method denies before preparation."
	}
	var boundMethods []string
	for _, method := range methods {
		if !preAuthNil(method.IdentifierBinder) {
			boundMethods = append(boundMethods, method.Name)
		}
	}
	if bindBase || len(boundMethods) != 0 {
		schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		schema["properties"].(map[string]any)["identifier"] = text(1024)
		var selected []any
		if bindBase {
			selected = append(selected, map[string]any{"not": map[string]any{"required": []string{"method"}}})
		}
		if len(boundMethods) != 0 {
			selected = append(selected, map[string]any{"required": []string{"method"}, "properties": map[string]any{"method": map[string]any{"enum": boundMethods}}})
		}
		schema["allOf"] = []any{map[string]any{"if": map[string]any{"anyOf": selected}, "then": map[string]any{"required": []string{"identifier"}}, "else": map[string]any{"not": map[string]any{"required": []string{"identifier"}}}}}
		definition["description"] = definition["description"].(string) + " Only selected target-bound profiles require identifier. Their trusted owner canonicalizes and binds that original target after IP admission, before preparation; a client-supplied binding is forbidden. Unbound profiles reject identifier."
	}
	var withoutRemember []any
	recoverySelected := purpose == session.PreAuthPhonePasswordRecovery
	if purpose != session.PreAuthSessionIssuance {
		withoutRemember = append(withoutRemember, map[string]any{"not": map[string]any{"required": []string{"method"}}})
	}
	var withoutRememberMethods []string
	for _, method := range methods {
		recoverySelected = recoverySelected || method.Purpose == session.PreAuthPhonePasswordRecovery
		if method.Purpose != session.PreAuthSessionIssuance {
			withoutRememberMethods = append(withoutRememberMethods, method.Name)
		}
	}
	if len(withoutRememberMethods) != 0 {
		withoutRemember = append(withoutRemember, map[string]any{"required": []string{"method"}, "properties": map[string]any{"method": map[string]any{"enum": withoutRememberMethods}}})
	}
	if len(withoutRemember) != 0 {
		schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		conditions, _ := schema["allOf"].([]any)
		schema["allOf"] = append(conditions, map[string]any{"if": map[string]any{"anyOf": withoutRemember}, "then": map[string]any{"not": map[string]any{"required": []string{"remember"}}}})
		rememberDescription := "Session-issuing profiles only: absent selects configured default; null is invalid. Recovery profiles forbid this member, including false, and never carry session policy. Flow TTL remains five minutes."
		if transferSelected {
			rememberDescription = "Ordinary login profiles only: absent selects configured default; null is invalid. Transfer targets and recovery profiles forbid this member, including false. Flow TTL remains five minutes."
		}
		schema["properties"].(map[string]any)["remember"].(map[string]any)["description"] = rememberDescription
	}
	if recoverySelected {
		definition["description"] = definition["description"].(string) + " Selected phone-password recovery is a distinct target-bound original purpose, not login; remember is forbidden and no session policy is resolved or issued."
	}
	if transferSelected {
		definition["description"] = definition["description"].(string) + " A selected transfer target opens only its original HTTPS browser flow, with no identifier or remember input. It neither consumes a transfer proof nor issues a user session."
		for _, method := range methods {
			if method.Origin != "" && method.Purpose == session.PreAuthSessionTransfer {
				definition["description"] = definition["description"].(string) + " The configured distinct target host accepts only the transfer-target method; it emits no login or device cookie."
				break
			}
		}
	}
	data, _ := json.Marshal(definition)
	return &identityhttp.WireOperation{Definition: data}
}
