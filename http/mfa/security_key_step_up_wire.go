package mfahttp

import (
	"encoding/json"
	"maps"
	"slices"

	auth "github.com/faustbrian/go-authentication/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
)

// securityKeyStepUpWire is the step-up arm of POST
// /v1/mfa/security-key-assert-options (verify false) or POST
// /v1/mfa/security-key-assert-verify (verify true).
func securityKeyStepUpWire(c SecurityKeyStepUpConfig, verify bool) *identityhttp.WireOperation {
	object := func(required []string, p map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": p}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	commit := map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}
	// Owner actions name an organization; factor management and disable
	// name a factor.
	var owners, factors []auth.Purpose
	for _, purpose := range c.Purposes {
		if securityKeyFactorPurpose(purpose) {
			factors = append(factors, purpose)
		} else {
			owners = append(owners, purpose)
		}
	}
	purposes := map[string]any{"type": "string", "enum": owners}
	organization := map[string]any{"type": "string", "pattern": "^[!-~]{1,128}$"}
	// bodies is the request schema: the owner-action object, the factor
	// object, or a oneOf of both when both are selected.
	bodies := func(fields []string, p map[string]any) any {
		var variants []any
		if len(owners) > 0 {
			props := maps.Clone(p)
			props["purpose"], props["organizationID"] = purposes, organization
			variants = append(variants, object(append(slices.Clone(fields), "purpose", "organizationID"), props))
		}
		if len(factors) > 0 {
			props := maps.Clone(p)
			props["purpose"], props["factorID"] = map[string]any{"type": "string", "enum": factors}, id
			variants = append(variants, object(append(slices.Clone(fields), "purpose", "factorID"), props))
		}
		if len(variants) == 1 {
			return variants[0]
		}
		return map[string]any{"oneOf": variants}
	}
	flag, operation, schemeName := "accepted", securityKeyAssertOptionsOperation, "MFASecurityKeyStepUpOptionsSession"
	if verify {
		flag, operation, schemeName = "verified", securityKeyAssertVerifyOperation, "MFASecurityKeyStepUpVerifySession"
	}
	codes := []string{"invalid_request", "denied", "unavailable", "origin_or_csrf_denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "conflict", "in_progress", "unknown"}
	if verify {
		codes = append(codes, "replay")
	} else {
		codes = append(codes, "options_unavailable")
	}
	failure := object([]string{flag, "commitOutcome", "error"}, map[string]any{flag: map[string]any{"const": false}, "commitOutcome": commit, "commandID": id, "error": map[string]any{"type": "string", "enum": codes}})
	var success, body any
	description := "Explicit authenticated security-key step-up options require singleton X-MFA-Variant: step-up, the original cookie, exact Origin, X-CSRF-Token and one Idempotency-Key. They issue identified assertion options for the account's confirmed security key, bound to the session, its version, the selected organization owner action and the organization. Options go only to the invocation that freshly committed the command; a same-key replay answers its metadata. No login, enrollment or session issuance."
	if verify {
		success = object([]string{"verified", "commitOutcome", "commandID", "proofID"}, map[string]any{"verified": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}, "commandID": id, "proofID": id})
		body = bodies([]string{"commandID", "optionsCommandID", "response"}, map[string]any{"commandID": id, "optionsCommandID": id, "response": map[string]any{"type": "object", "writeOnly": true}})
		description = "Explicit authenticated security-key step-up verify requires singleton X-MFA-Variant: step-up, the original cookie, exact Origin and X-CSRF-Token. The purpose and organizationID must be the ones the options bound; any other scope is refused before anything is written. A user-verified assertion advances the key's counter, consumes the ceremony and stores one action- and organization-bound proof in one commit. Only a fresh known commit reveals the proofID; a replay, ambiguity or expiry never redelivers it. No login, enrollment or session issuance."
	} else {
		success = object([]string{"accepted", "commitOutcome", "commandID", "replayed"}, map[string]any{"accepted": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}, "commandID": id, "replayed": map[string]any{"type": "boolean"}, "expiresAt": map[string]any{"type": "string", "format": "date-time"}, "options": map[string]any{"type": "object"}})
		body = bodies(nil, map[string]any{})
	}
	if slices.Contains(factors, mfa.SecurityKeyFactorUpdatePurpose) {
		description += " Purpose identity.mfa.factor-update names, in factorID instead of organizationID, the one confirmed factor its proof may change."
	}
	if slices.Contains(factors, mfa.SecurityKeyDisablePurpose) {
		description += " Purpose identity.mfa.disable names, in factorID instead of organizationID, the one confirmed key whose proof may disable MFA."
	}
	response := func(s any) any {
		return map[string]any{"description": "No-store original step-up metadata. Never a session.", "content": map[string]any{"application/json": map[string]any{"schema": s}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"202", "400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["202"].(map[string]any)["description"] = "The outcome is not known yet (unknown) or the command is still running (in_progress): repeat the same command. No proof in JSON."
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
