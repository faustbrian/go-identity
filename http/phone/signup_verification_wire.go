package phonehttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func signupVerificationWire(enrollment *VerificationConfig, mode int, operation string) *identityhttp.WireOperation {
	definition := verificationDefinition(mode, operation)
	parameters := definition["parameters"].([]any)
	csrf := parameters[1].(map[string]any)
	parameters = append(parameters[:1:1], parameters[2:]...)
	security := []any{map[string]any{"IdentityPhoneSignupFlow": []any{}, "IdentityPhoneDevice": []any{}}}
	schemes := []identityhttp.WireComponent{
		{Name: "IdentityPhoneSignupFlow", Definition: []byte(`{"type":"apiKey","in":"cookie","name":"__Host-identity_flow"}`)},
		{Name: "IdentityPhoneDevice", Definition: []byte(`{"type":"apiKey","in":"cookie","name":"__Host-identity_device"}`)},
	}
	description := "Explicit public phone signup with exact HTTPS tenant Origin, original phone-signup flow cookie and signed browser device. Send requires Idempotency-Key and accepts without revealing number availability. Verify forbids Idempotency-Key; only fresh successful verification issues a session cookie and synchronizer."
	request := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	if mode == 0 {
		incumbent := request["schema"].(map[string]any)
		fields := incumbent["properties"].(map[string]any)
		signup := phoneWireObject([]string{"flowID", "number"}, map[string]any{"flowID": fields["flowID"], "number": fields["number"]})
		request["schema"] = signup
		if enrollment != nil {
			request["schema"] = map[string]any{"oneOf": []any{signup, incumbent}}
		}
	}
	if enrollment != nil {
		description += " A session cookie or X-CSRF-Token selects enrollment only; enrollment requires both the original session and its stored synchronizer, and Send also requires proofID and browser device. There is no fallback."
		csrf["required"] = false
		csrf["description"] = "Required for enrollment and absent for public signup."
		parameters = append(parameters, csrf)
		incumbent := definition["security"].([]any)[0].(map[string]any)
		incumbent["IdentityPhoneEnrollmentCSRF"] = []any{}
		security = append(security, incumbent)
		schemes = append(append(enrollmentSecuritySchemes(*enrollment), schemes[0]), identityhttp.WireComponent{
			Name: "IdentityPhoneEnrollmentCSRF", Definition: []byte(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`),
		})
	}
	definition["description"], definition["parameters"], definition["security"] = description, parameters, security
	applySignupPhoneResponses(definition["responses"].(map[string]any), mode == 0, enrollment != nil)
	data, _ := json.Marshal(definition)
	return &identityhttp.WireOperation{Definition: data, SecuritySchemes: schemes}
}

func phoneWireObject(required []string, fields map[string]any) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
}

func applySignupPhoneResponses(responses map[string]any, send, combined bool) {
	fields := func() map[string]any {
		return map[string]any{
			"commandID":     map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}},
			"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}},
		}
	}
	status, flag := "200", "verified"
	if send {
		status, flag = "202", "accepted"
	}
	for code, datum := range responses {
		response := datum.(map[string]any)
		wire := response["content"].(map[string]any)["application/json"].(map[string]any)
		incumbent := wire["schema"]
		value := fields()
		value[flag] = map[string]any{"const": code == status}
		required := []string{flag, "commitOutcome"}
		var schema any
		if !send && code != status {
			variants := incumbent.(map[string]any)["oneOf"].([]any)
			value["recovery"] = variants[1].(map[string]any)["properties"].(map[string]any)["recovery"]
		}
		if code == status {
			value["commitOutcome"] = map[string]any{"const": "committed"}
			required = append(required, "commandID")
			if !send {
				cases := incumbent.(map[string]any)["oneOf"].([]any)
				value["recovery"] = cases[0].(map[string]any)["properties"].(map[string]any)["recovery"]
				value["sessionID"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
				required = append(required, "sessionID", "recovery")
				response["headers"] = map[string]any{
					"Set-Cookie":   map[string]any{"description": "Secure session cookie on fresh signup only.", "schema": map[string]any{"type": "string"}},
					"X-CSRF-Token": map[string]any{"description": "Fresh session synchronizer on signup only.", "schema": map[string]any{"type": "string"}},
				}
			}
			response["description"] = "Fresh known signup commitment, or selected enrollment result when enabled."
			schema = phoneWireObject(required, value)
		} else {
			delete(response["content"].(map[string]any), "text/plain")
			value["error"] = map[string]any{"type": "string"}
			generic := phoneWireObject([]string{"error"}, map[string]any{"error": value["error"]})
			schema = map[string]any{"anyOf": []any{generic, phoneWireObject(append(required, "error"), value)}}
			if combined && code == "403" {
				response["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
			}
			if send && code == "429" {
				response["description"] = "A definite refusal with commitOutcome not_committed: delivery admission, or the number's resend interval or hourly send limit, alike whether or not the number is taken. Nothing was sent. A send-family refusal is final for its Idempotency-Key, even after Retry-After has passed; send again after Retry-After with a new key."
				response["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Whole seconds, 1 to 3600, before a send with a new Idempotency-Key can be accepted; 1 once the wait has passed.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
			}
		}
		if combined {
			schema = map[string]any{"anyOf": []any{schema, incumbent}}
		}
		wire["schema"] = schema
	}
}
