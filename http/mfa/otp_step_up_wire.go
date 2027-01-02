package mfahttp

import (
	"encoding/json"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// otpStepUpWire is the step-up arm of POST /v1/mfa/otp-send (verify false)
// or POST /v1/mfa/otp-verify (verify true).
func otpStepUpWire(c OTPActiveStepUpConfig, verify bool) *identityhttp.WireOperation {
	object := func(required []string, p map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": p}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	commit := map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}
	purposes := map[string]any{"type": "string", "enum": c.Purposes}
	flag, operation, schemeName := "accepted", "identity.mfa.otp-send", "MFAOTPStepUpSendSession"
	if verify {
		flag, operation, schemeName = "verified", "identity.mfa.otp-verify", "MFAOTPStepUpVerifySession"
	}
	codes := []string{"invalid_request", "denied", "unavailable", "origin_or_csrf_denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "conflict", "in_progress", "unknown"}
	if verify {
		codes = append(codes, "replay")
	} else {
		codes = append(codes, "send_limited")
	}
	failure := object([]string{flag, "commitOutcome", "error"}, map[string]any{flag: map[string]any{"const": false}, "commitOutcome": commit, "commandID": id, "error": map[string]any{"type": "string", "enum": codes}})
	var success, body any
	description := "Explicit authenticated OTP step-up send requires singleton X-MFA-Variant: step-up, the original cookie, exact Origin, X-CSRF-Token and one Idempotency-Key. It queues one purpose-bound email challenge for the selected purpose; a same-key replay answers the original command and challenge and sends nothing. Queued metadata is never provider delivery or verification. No login, enrollment, recipient, subject or session issuance."
	if verify {
		success = object([]string{"verified", "commitOutcome", "commandID", "proofID"}, map[string]any{"verified": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}, "commandID": id, "proofID": id})
		body = object([]string{"commandID", "factorID", "sendCommandID", "code", "purpose"}, map[string]any{"commandID": id, "factorID": id, "sendCommandID": id, "code": map[string]any{"type": "string", "minLength": 4, "maxLength": 128, "writeOnly": true}, "purpose": purposes})
		description = "Explicit authenticated OTP step-up verify requires singleton X-MFA-Variant: step-up, the original cookie, exact Origin and X-CSRF-Token. Fixed original quota and deadlines precede atomic code, replay and proof verification. Only a fresh known commit reveals the action-bound proofID; a replay, ambiguity or expiry never redelivers it. A 503 unavailable may follow a committed verification whose proof stamp leads this host beyond the bounded clock lead; the retry answers 409 replay without a proof. No login, enrollment, subject override or session issuance."
	} else {
		success = object([]string{"accepted", "commitOutcome", "commandID", "challengeID", "deliveryState"}, map[string]any{"accepted": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}, "commandID": id, "challengeID": id, "deliveryState": map[string]any{"const": "queued"}})
		body = object([]string{"factorID", "channel", "purpose"}, map[string]any{"factorID": id, "channel": map[string]any{"const": "email"}, "purpose": purposes})
	}
	response := func(s any) any {
		return map[string]any{"description": "No-store original step-up metadata. Never a code, recipient or session.", "content": map[string]any{"application/json": map[string]any{"schema": s}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"202", "400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["202"].(map[string]any)["description"] = "The outcome is not known yet (unknown) or the command is still running (in_progress): repeat the same command. No proof or code in JSON."
	for _, status := range []string{"202", "409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	parameters := []any{
		map[string]any{"name": "X-MFA-Variant", "in": "header", "required": true, "schema": map[string]any{"const": "step-up"}},
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "enum": c.TrustedOrigins}},
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 43, "maxLength": 43}},
	}
	if !verify {
		parameters = append(parameters, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}})
	}
	definition, _ := json.Marshal(map[string]any{"operationId": operation, "description": description, "security": []any{map[string]any{schemeName: []string{}}}, "parameters": parameters,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}, "responses": responses})
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Original authenticated session; never a newly issued session."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}

// mergeStepUpWire adds the step-up arm to a route's login arm: the header
// selects authority, so both bodies and every response stay admitted.
func mergeStepUpWire(base, active *identityhttp.WireOperation, origins []identityhttp.Origin) (*identityhttp.WireOperation, error) {
	var a, b map[string]any
	if json.Unmarshal(base.Definition, &a) != nil || a == nil || json.Unmarshal(active.Definition, &b) != nil || b == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	a["description"] = a["description"].(string) + " " + b["description"].(string)
	security, _ := a["security"].([]any)
	a["security"] = append(security, b["security"].([]any)...)
	content := func(v any) map[string]any {
		return v.(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	}
	content(a["requestBody"])["schema"] = map[string]any{"anyOf": []any{content(a["requestBody"])["schema"], content(b["requestBody"])["schema"]}}
	responses := a["responses"].(map[string]any)
	for status, value := range b["responses"].(map[string]any) {
		if old, ok := responses[status]; ok {
			content(old)["schema"] = map[string]any{"anyOf": []any{content(old)["schema"], content(value)["schema"]}}
		} else {
			responses[status] = value
		}
	}
	parameters, _ := a["parameters"].([]any)
	found := map[string]bool{}
	for _, value := range parameters {
		p := value.(map[string]any)
		name, _ := p["name"].(string)
		found[name] = true
		if name == "Origin" {
			values := []any{}
			if schema, ok := p["schema"].(map[string]any); ok {
				if enum, ok := schema["enum"].([]any); ok {
					values = enum
				}
			}
			for _, origin := range origins {
				if !slices.Contains(values, any(string(origin))) {
					values = append(values, string(origin))
				}
			}
			p["schema"] = map[string]any{"type": "string", "enum": values}
		}
	}
	for _, value := range b["parameters"].([]any) {
		p := value.(map[string]any)
		name, _ := p["name"].(string)
		if found[name] {
			continue
		}
		// Present only on the step-up arm, so optional on the merged route.
		p["required"] = false
		parameters = append(parameters, p)
	}
	a["parameters"] = parameters
	merged := *base
	definition, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	merged.Definition = definition
	for _, scheme := range active.SecuritySchemes {
		if !slices.ContainsFunc(merged.SecuritySchemes, func(x identityhttp.WireComponent) bool { return x.Name == scheme.Name }) {
			merged.SecuritySchemes = append(merged.SecuritySchemes, scheme)
		}
	}
	return &merged, nil
}

// withVariantRefusalWire admits stepUpDispatch's bare 400 refusal, written
// before either arm runs, beside the route's own 400 failure.
func withVariantRefusalWire(w *identityhttp.WireOperation) (*identityhttp.WireOperation, error) {
	var d map[string]any
	if w == nil || json.Unmarshal(w.Definition, &d) != nil || d == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	responses, _ := d["responses"].(map[string]any)
	refusal, _ := responses["400"].(map[string]any)
	content, _ := refusal["content"].(map[string]any)
	media, _ := content["application/json"].(map[string]any)
	if media == nil || media["schema"] == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	variantError := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"const": "invalid_request"}}}
	media["schema"] = map[string]any{"oneOf": []any{media["schema"], variantError}}
	definition, err := json.Marshal(d)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out := *w
	out.Definition = definition
	return &out, nil
}

// withOAuthVariantWire documents an OAuth-origin completion arm named kind:
// its description, and "oauth" in the X-MFA-Variant enum, required when no
// original-primary arm answers an absent header.
func withOAuthVariantWire(w *identityhttp.WireOperation, required bool, kind string) (*identityhttp.WireOperation, error) {
	var definition map[string]any
	if w == nil || json.Unmarshal(w.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	description, _ := definition["description"].(string)
	definition["description"] = description + " " + kind + " completion requires singleton X-MFA-Variant: oauth and the exact original browser of an OAuth signin that required MFA; send that signin's X-MFA-Token response header value as the body token and its challengeID as continuationID. After a redirect or form-post OAuth signin the bearer is instead in the __Secure-identity_mfa_handoff cookie (Path=/v1/mfa): omit token and send the redirect's challengeID; every answer clears the cookie, and a body token beside the cookie is refused. It never becomes a default or accepts password, email, passkey or phone provenance."
	parameters, _ := definition["parameters"].([]any)
	found := false
	for _, value := range parameters {
		p, _ := value.(map[string]any)
		if p == nil || p["name"] != "X-MFA-Variant" {
			continue
		}
		found = true
		var variants []any
		if schema, ok := p["schema"].(map[string]any); ok {
			variants, _ = schema["enum"].([]any)
		}
		if !slices.Contains(variants, any("oauth")) {
			variants = append(variants, "oauth")
		}
		p["schema"] = map[string]any{"type": "string", "enum": variants}
		if required {
			p["required"] = true
		}
	}
	if !found {
		parameters = append(parameters, map[string]any{"name": "X-MFA-Variant", "in": "header", "required": required, "schema": map[string]any{"type": "string", "enum": []any{"oauth"}}})
	}
	definition["parameters"] = parameters
	encoded, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out := *w
	out.Definition = encoded
	return &out, nil
}

// withOTPOriginWire adds origin to the documented Origin header values of an
// OTP login wire whose arms share request and response shapes.
func withOTPOriginWire(w *identityhttp.WireOperation, origin identityhttp.Origin) (*identityhttp.WireOperation, error) {
	var definition map[string]any
	if w == nil || json.Unmarshal(w.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	parameters, _ := definition["parameters"].([]any)
	for _, value := range parameters {
		p, _ := value.(map[string]any)
		if p == nil || p["name"] != "Origin" {
			continue
		}
		schema, _ := p["schema"].(map[string]any)
		values, _ := schema["enum"].([]any)
		if values == nil {
			continue
		}
		if !slices.Contains(values, any(string(origin))) {
			values = append(values, string(origin))
		}
		p["schema"] = map[string]any{"type": "string", "enum": values}
	}
	encoded, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out := *w
	out.Definition = encoded
	return &out, nil
}
