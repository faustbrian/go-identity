package otphttp

import (
	"encoding/json"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewPasswordResetFeature selects exactly email-code reset Send, completion and
// original metadata recovery. It is mutually exclusive with another profile at
// /v1/otp/send. Omission exposes no reset routes or metadata. No initiation,
// signin, link reset, phone reset or UI is selected. Construction invokes no owner.
func NewPasswordResetFeature(c PasswordResetConfig) (identityhttp.Feature, error) {
	constructors := []func(PasswordResetConfig) (http.Handler, error){NewPasswordResetSendHandler, NewPasswordResetHandler, NewPasswordResetRecoveryHandler}
	ids := []string{"identity.otp.send", "identity.otp.password-reset", "identity.otp.password-reset.recover"}
	operations := make([]identityhttp.OperationDescriptor, 0, len(ids))
	for mode, id := range ids {
		handler, err := constructors[mode](c)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/otp", OperationID: id, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = passwordResetWire(mode)
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/otp", Operations: operations})
}

// passwordResetWireObject decodes a wire definition this package generated.
func passwordResetWireObject(raw []byte) map[string]any {
	var definition map[string]any
	if err := json.Unmarshal(raw, &definition); err != nil || definition == nil {
		//glippy:ignore lifecycle/no-process-control -- the definition is this package's own json.Marshal output; a non-object is a programming error that previously panicked on the nil map write
		panic("otphttp: generated wire definition is not a JSON object")
	}
	return definition
}

func passwordResetWire(mode int) *identityhttp.WireOperation {
	if mode == 0 {
		wire := emailSigninSendWireSelected(false)
		definition := passwordResetWireObject(wire.Definition)
		definition["description"] = "Selected email/password-reset/sessionless profile only. Exact initiating HTTPS tenant Origin, original purpose-bound flow cookie and existing signed device are required. Closed flowID/email and header-only idempotency; Authorization, session synchronizer, identity/purpose/target overrides, queries and trailers deny. Native issuance and suppression have identical acknowledgment; acceptance is not recipient existence or delivery. No signin fallback or session issuance."
		wire.Definition, _ = json.Marshal(definition)
		return wire
	}
	// Retain the established exact code-free correlation representation; its
	// shape is shared, but only selected native reset authorizes its contents.
	base := signinRecoveryWire()
	definition := passwordResetWireObject(base.Definition)
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := body["properties"].(map[string]any)
	id, recovery := properties["flowID"], properties["recovery"]
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	security := map[string]any{"IdentityOTPOriginalFlow": []any{}}
	operation := "identity.otp.password-reset.recover"
	if mode == 1 {
		operation = "identity.otp.password-reset"
		body = object([]string{"flowID", "sendCommandID", "code", "newPassword"}, map[string]any{
			"flowID": id, "sendCommandID": id, "code": map[string]any{"type": "string", "pattern": "^[!-~]{4,128}$", "writeOnly": true},
			"newPassword": map[string]any{"type": "string", "minLength": 1, "maxLength": 1 << 20, "writeOnly": true, "description": "Exact unnormalized replacement password; bounded deployment decoder limits may be smaller."},
		})
		security["IdentityOTPBrowserDevice"] = []any{}
	}
	definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"] = body
	definition["operationId"], definition["security"] = operation, []any{security}
	definition["description"] = "Selected sessionless email-code reset. Exact HTTPS initiating tenant Origin and original flow cookie; completion also requires original signed device. No Authorization, session synchronizer, Idempotency-Key, query, trailer, public capability, user/credential override or remember choice. Completion authenticates original source before challenge budgets and calls the native joint reset once. Recovery accepts only original code-free correlation, uses IP admission but no live source/challenge debit, and never retries execution. No cookie, session or CSRF response token, even on committed history. Unknown is not rollback."
	positive := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	committed := object([]string{"completed", "commandID", "commitOutcome", "credentialVersion", "sessionsRevoked", "recovery"}, map[string]any{
		"completed": map[string]any{"const": mode == 1}, "commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "credentialVersion": positive, "sessionsRevoked": map[string]any{"const": true}, "recovery": recovery,
	})
	success := any(committed)
	if mode == 2 {
		uncommitted := object([]string{"completed", "commandID", "commitOutcome", "recovery"}, map[string]any{"completed": map[string]any{"const": false}, "commandID": id, "commitOutcome": map[string]any{"const": "not_committed"}, "recovery": recovery})
		success = map[string]any{"oneOf": []any{committed, uncommitted}}
	}
	errorCode := map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "origin_denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "conflict", "in_progress", "unavailable"}}
	failed := object([]string{"completed", "commitOutcome", "error"}, map[string]any{"completed": map[string]any{"const": false}, "commandID": id, "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}, "recovery": recovery, "error": errorCode})
	failure := map[string]any{"oneOf": []any{object([]string{"error"}, map[string]any{"error": errorCode}), failed}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "Original credential-free reset status; no-store/nosniff. No session or response credential. Correlation is not authority.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	definition["responses"] = responses
	base.Definition, _ = json.Marshal(definition)
	// Send declares the common original-flow/device components for this closed
	// three-operation feature. These operations only reference those declarations.
	base.SecuritySchemes = nil
	return base
}
