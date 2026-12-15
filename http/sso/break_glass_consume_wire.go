package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func breakGlassConsumeWire() *identityhttp.WireOperation {
	const version = `{"type":"integer","minimum":1,"maximum":18446744073709551614,"description":"Exact original organization enforcement revision, not the browser-initiation authorization policy version."}`
	const proof = `{"type":"string","minLength":1,"maxLength":4096,"description":"Original native one-use capability in its exact cap1 token format; at most 4096 UTF-8 bytes. Secret, never logged or returned. Parsing alone confers no authority."}`
	const flow = `{"type":"string","minLength":22,"maxLength":22,"pattern":"^[A-Za-z0-9_-]{22}$","description":"Exact original scoped recovery pre-auth transaction ID. Requires its matching dedicated strict recovery-flow cookie; an ordinary flow or session is not a substitute."}`
	const body = `{"type":"object","additionalProperties":false,"required":["organizationID","policyVersion","capability","preAuthID"],"properties":{"organizationID":` + directoryWireProvider + `,"policyVersion":` + version + `,"capability":` + proof + `,"preAuthID":` + flow + `}}`
	const result = `{"type":"object","additionalProperties":false,"required":["recoverySessionID","auditID","expiresAt","commitOutcome"],"properties":{"recoverySessionID":` + directoryWireID + `,"auditID":` + directoryWireProvider + `,"expiresAt":{"type":"string","format":"date-time","description":"Authoritative native original expiry, at most five minutes and never later than either the original scoped browser flow or capability expiry. Cookie Max-Age rounds remaining seconds down; retry does not extend it."},"commitOutcome":{"const":"committed"}}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": breakGlassConsumeOperation,
		"summary":     "Consume one original grant into restricted SSO recovery",
		"description": "Explicit one-use profile for POST /v1/sso/break-glass/consume. Requires an exact trusted HTTPS tenant Origin, a native organization-bound capability and the original scoped recovery pre-auth ID plus __Host-identity_sso_recovery_flow cookie. Referer, ordinary-flow cookies, ordinary sessions and bearer-header authentication are not fallbacks. Idempotency-Key and commandID are forbidden. Recovery intent is fixed to native SSO enforcement-disable only; clients cannot choose actor, recipient, audience, session identity, lifetime or external policy. Native observation supplies the authenticated original recipient for shared atomic rate.admin admission; native consumption repeats authorization and atomically burns the grant and flow with the restricted recovery session and distinct identity.sso.use_break_glass audit. Only a fresh confirmed success delivers the dedicated Strict, Secure, host-only recovery credential and readable CSRF cookies together, capped at original expiry, then clears the original recovery-flow cookie. No ordinary authentication session is minted. Replayed, denied, unavailable or unknown outcomes return no credential, raw proof or fresh retry identity. All responses are no-store.",
		"security":    json.RawMessage(`[{"SSOBreakGlassConsumeFlow":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Origin","in":"header","required":true,"schema":{"type":"string","format":"uri","maxLength":2048}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Fresh confirmed restricted recovery with original metadata and dedicated recovery-only cookies, never an ordinary session.","headers":{"Set-Cookie":{"schema":{"type":"string"},"description":"Dedicated Strict recovery bearer and browser-readable CSRF cookies, each bounded by the original native expiry, plus original recovery-flow deletion."}},"content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Malformed, duplicate or unsupported input after trusted-envelope admission, including a forbidden idempotency key or client command identity."}`),
			"403": json.RawMessage(`{"description":"Trusted resolver rejected an oversized request envelope before body decoding; or tenant, exact Origin, original scoped browser proof, capability, recipient, organization or current enforcement revision denied. No credential."}`),
			"409": json.RawMessage(`{"description":"Stable original replay or conflict denial; no credential or fresh retry identity."}`),
			"429": json.RawMessage(`{"description":"Shared atomic administrative admission denied; no redemption or credential.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Dependency unavailable, original outcome unresolved or native disclosure invalid; no credential, raw diagnostic or fresh retry identity."}`),
		},
	})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{
		{Name: "SSOBreakGlassConsumeFlow", Definition: json.RawMessage(`{"type":"apiKey","in":"cookie","name":"__Host-identity_sso_recovery_flow"}`)},
	}}
}
