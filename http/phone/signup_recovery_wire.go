package phonehttp

import (
	"encoding/json"
	"maps"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func signupRecoveryWire(enrollment *VerificationConfig, operation string) *identityhttp.WireOperation {
	definition := verificationDefinition(2, operation)
	request := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	incumbentRequest := request["schema"]
	fields := incumbentRequest.(map[string]any)["properties"].(map[string]any)
	signup := phoneWireObject([]string{"method", "flowID", "recovery"}, map[string]any{
		"method": map[string]any{"type": "string", "const": signupRecoveryMethod}, "flowID": fields["flowID"], "recovery": fields["recovery"],
	})
	request["schema"] = signup
	parameters := definition["parameters"].([]any)
	csrf := parameters[1].(map[string]any)
	parameters = parameters[:1:1]
	security := []any{map[string]any{"IdentityPhoneSignupFlow": []any{}, "IdentityPhoneDevice": []any{}}}
	description := "Code-free original public phone-signup recovery: method must be phone-signup. Requires exact HTTPS tenant Origin, original pre-auth flow cookie, signed browser device and the unchanged returned recovery object. It never requires an executable challenge, compares a code, creates a command, renews custody or delivers session credentials. Session identity describes historical effects only. Authorization, X-CSRF-Token and Idempotency-Key are forbidden for this selected profile; an ambient session cookie does not change it."
	if enrollment != nil {
		request["schema"] = map[string]any{"oneOf": []any{signup, incumbentRequest}}
		csrf["required"] = false
		csrf["description"] = "Required only for enrollment recovery, which omits method and retains its original stored-session synchronizer. Public signup forbids this header."
		parameters = append(parameters, csrf)
		security = append(security, map[string]any{"IdentityPhoneSession": []any{}, "IdentityPhoneEnrollmentCSRF": []any{}})
		description += " Omitted method selects enrollment recovery only, requiring its original session cookie and stored synchronizer. Neither profile falls back to the other."
	}
	definition["description"], definition["parameters"], definition["security"] = description, parameters, security
	for code, datum := range definition["responses"].(map[string]any) {
		response := datum.(map[string]any)
		content := response["content"].(map[string]any)
		wire := content["application/json"].(map[string]any)
		incumbent := wire["schema"]
		var properties map[string]any
		if code == "200" {
			properties = incumbent.(map[string]any)["properties"].(map[string]any)
		} else {
			variants := incumbent.(map[string]any)["oneOf"].([]any)
			properties = variants[1].(map[string]any)["properties"].(map[string]any)
		}
		// Do not mutate the incumbent's map when retaining its alternative.
		values := make(map[string]any, len(properties))
		for key, value := range properties {
			if key != "accepted" {
				values[key] = value
			}
		}
		required := []string{"verified", "commitOutcome"}
		if code == "200" {
			required = append(required, "commandID", "recovery")
			values["sessionID"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
		} else {
			required = append(required, "error")
			if code == "403" {
				// Signup emits a JSON Origin denial; enrollment retains its own
				// synchronizer errors and plaintext Origin response unchanged.
				errorSchema := maps.Clone(values["error"].(map[string]any))
				errorSchema["enum"] = append(slices.Clone(errorSchema["enum"].([]string)), "origin_denied")
				values["error"] = errorSchema
			}
		}
		var schema any = phoneWireObject(required, values)
		if code != "200" {
			schema = map[string]any{"anyOf": []any{phoneWireObject([]string{"error"}, map[string]any{"error": values["error"]}), schema}}
		}
		if enrollment != nil {
			schema = map[string]any{"anyOf": []any{schema, incumbent}}
		} else {
			delete(content, "text/plain")
		}
		wire["schema"] = schema
		response["description"] = "Original code-free history only; verified is false and no credential headers are delivered. Unknown does not prove rollback."
	}
	data, _ := json.Marshal(definition)
	return &identityhttp.WireOperation{Definition: data}
}
