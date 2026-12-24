package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func domainVerificationWire(cookieName, operation string) *identityhttp.WireOperation {
	const identifier = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[!-~]+$"}`
	const version = `{"type":"integer","minimum":1,"maximum":18446744073709551614}`
	const one = `{"type":"integer","const":1}`
	const domain = `{"type":"string","minLength":3,"maxLength":253}`
	const timestamp = `{"type":"string","format":"date-time"}`
	const method = `{"type":"string","enum":["dns-txt","https-well-known"],"description":"Proof method: a DNS TXT record at _golib-sso.{domain}, or an HTTPS response at https://{domain}/.well-known/golib-sso. Verification must name the challenge's method."}`
	properties := map[string]json.RawMessage{"method": json.RawMessage(method), "providerID": json.RawMessage(identifier), "providerVersion": json.RawMessage(version), "claimID": json.RawMessage(identifier), "domain": json.RawMessage(domain), "expectedOwnershipVersion": json.RawMessage(version), "claimVersion": json.RawMessage(one)}
	required := []string{"method", "providerID", "providerVersion", "claimID", "domain", "expectedOwnershipVersion", "claimVersion"}
	summary := "Issue an initial native provider-bound domain challenge"
	description := "Requires the original same-origin password cookie and synchronizer, current org:sso-write authority, shared rate.admin and an installed disabled configured OIDC provider with the exact pending domain/version. Issues generation one only; Idempotency-Key is forbidden. Returns the public DNS or HTTPS publication metadata only after the actual native issuance commits. No bearer capability, ownership proof, provider exchange, enablement, takeover or rotation is selected."
	result := map[string]json.RawMessage{"providerID": json.RawMessage(identifier), "providerVersion": json.RawMessage(version), "claimID": json.RawMessage(identifier), "domain": json.RawMessage(domain), "claimVersion": json.RawMessage(one), "challengeVersion": json.RawMessage(one), "method": json.RawMessage(`{"type":"string","enum":["dns-txt","https-well-known"]}`), "expiresAt": json.RawMessage(timestamp), "completion": json.RawMessage(directoryWireCompletion)}
	resultRequired := []string{"providerID", "providerVersion", "claimID", "domain", "claimVersion", "challengeVersion", "method", "expiresAt", "completion"}
	parameters := json.RawMessage(`[]`)
	sessionScheme, csrfScheme := "SSODomainChallengeSession", "SSODomainChallengeCSRF"
	if operation == domainVerificationOperation {
		sessionScheme, csrfScheme = "SSODomainVerifySession", "SSODomainVerifyCSRF"
		properties["challengeVersion"] = json.RawMessage(one)
		required = append(required, "challengeVersion")
		summary = "Verify the original selected provider-bound domain challenge"
		description = "Requires original same-origin cookie/synchronizer, current org:sso-write authority, shared rate.provider for the actual configured provider and exactly one Idempotency-Key. Only a missing-key native preparation performs one bounded observation by the challenge's method (DNS TXT, or HTTPS well-known with no redirect followed and only status 200 accepted). The existing Organization proof command atomically consumes the original grant and commits proof/audit/event. Matching historical keys recover the identical original proof snapshot, without DNS, execution or renewed expiry, even after later provider enablement. The result grants no present routing authority."
		parameters = json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`)
		result["proofVersion"] = json.RawMessage(one)
		result["observedAt"] = json.RawMessage(timestamp)
		resultRequired = append(resultRequired, "proofVersion", "observedAt")
	} else {
		result["ownershipVersion"] = json.RawMessage(version)
		result["issuedAt"] = json.RawMessage(timestamp)
		result["owner"] = json.RawMessage(`{"type":"string","minLength":1,"maxLength":283,"description":"TXT record name for dns-txt; exact well-known URL for https-well-known."}`)
		result["value"] = json.RawMessage(`{"type":"string","pattern":"^golib-sso=[a-f0-9]{64}$"}`)
		resultRequired = append(resultRequired, "ownershipVersion", "issuedAt", "owner", "value")
	}
	body, _ := json.Marshal(map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties})
	response, _ := json.Marshal(map[string]any{"type": "object", "additionalProperties": false, "required": resultRequired, "properties": result})
	security := []map[string][]string{{sessionScheme: {}, csrfScheme: {}}}
	definition, err := json.Marshal(map[string]any{"operationId": operation, "summary": summary, "description": description, "security": security, "parameters": parameters, "requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + string(body) + `}}}`), "responses": map[string]json.RawMessage{
		"200": json.RawMessage(`{"description":"Committed original public projection; not current routing authority.","content":{"application/json":{"schema":` + string(response) + `}}}`),
		"400": json.RawMessage(`{"description":"Invalid or unsupported request or key transport."}`),
		"403": json.RawMessage(`{"description":"Original browser, configured provider scope, authorization or publication denied."}`),
		"409": json.RawMessage(`{"description":"Original key/intent, provider, claim or selected generation conflict."}`),
		"429": json.RawMessage(`{"description":"Canonical shared rate budget exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
		"503": json.RawMessage(`{"description":"Observation, current authority or original outcome unavailable; no proof projection."}`),
	}})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	cookie, err := json.Marshal(map[string]string{"type": "apiKey", "in": "cookie", "name": cookieName})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: sessionScheme, Definition: cookie}, {Name: csrfScheme, Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)}}}
}
