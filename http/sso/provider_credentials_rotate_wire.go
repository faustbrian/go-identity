package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-sso"
)

func providerCredentialsRotateWire(cookieName, protocol string, enabledCutover bool) *identityhttp.WireOperation {
	profile, purpose, excluded := "OIDC", "client-secret", "OAuth2/SAML"
	if protocol == "oauth2" {
		profile, excluded = "OAuth2", "OIDC/SAML"
	} else if protocol == "saml" {
		profile, purpose, excluded = "SAML SP signing", sso.SAMLSigningCredentialPurpose, "OIDC/OAuth2, IdP pin replacement"
	}
	summary := "Rotate encrypted credentials of a disabled static " + profile + " provider"
	if protocol == "saml" {
		summary = "Rotate encrypted SAML SP signing credentials of a disabled static provider"
	}
	const version = `{"type":"integer","minimum":1,"maximum":18446744073709551614}`
	const timestamp = `{"type":"string","format":"date-time","maxLength":27,"pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]{0,5}[1-9])?Z$","description":"Canonical UTC RFC3339Nano at whole-microsecond precision; original lifetime is never renewed."}`
	const reference = `{"type":"object","additionalProperties":false,"required":["envelope","generation","issuedAt","expiresAt"],"properties":{"envelope":{"type":"string","minLength":2,"maxLength":43691,"pattern":"^[A-Za-z0-9_-]+$","description":"Canonical unpadded base64url encrypted envelope; at most 32768 decoded bytes."},"generation":{"type":"string","minLength":1,"maxLength":20,"pattern":"^[1-9][0-9]{0,19}$","description":"Canonical positive decimal uint64, at most 18446744073709551615."},"issuedAt":` + timestamp + `,"expiresAt":` + timestamp + `}}`
	overlap := `{"type":"object","additionalProperties":false,"required":["mode"],"properties":{"mode":{"const":"none"}}}`
	selection, remains := "Only encrypted-reference ingress and explicit no-overlap are selected.", "provider remains disabled"
	if enabledCutover {
		overlap = `{"type":"object","additionalProperties":false,"required":["mode"],"properties":{"mode":{"enum":["none","enabled-immediate"],"description":"none rotates a disabled provider; enabled-immediate replaces an enabled provider's installed ` + purpose + ` credential with no usable predecessor or grace period."}}}`
		selection, remains = "Only encrypted-reference ingress with explicit no-overlap or enabled immediate cutover is selected; cutover refuses sign-ins bound to the predecessor.", "provider enablement is unchanged"
		summary = "Rotate encrypted credentials of a static " + profile + " provider, including immediate enabled cutover"
	}
	body := `{"type":"object","additionalProperties":false,"required":["providerID","expectedVersion","credentialReference","overlapPolicy"],"properties":{"providerID":` + directoryWireProvider + `,"expectedVersion":` + version + `,"credentialReference":` + reference + `,"overlapPolicy":` + overlap + `}}`
	const result = `{"type":"object","additionalProperties":false,"required":["providerID","version","active","reconciliationRequired","completion"],"properties":{"providerID":` + directoryWireProvider + `,"version":` + directoryWireVersion + `,"active":{"const":true},"reconciliationRequired":{"const":false},"completion":` + directoryWireCompletion + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": providerCredentialsRotateOperation,
		"summary":     summary,
		"description": "Requires current same-origin session cookie and synchronizer, fresh native org:sso-credentials authority, shared admin quota and exactly one original Idempotency-Key. Preserve the complete request and key on retry. " + selection + " Tenant comes from the trusted host; organization and envelope key are bound configuration. Protocol " + protocol + ", purpose " + purpose + " and credentials-rotate audience are fixed. Native current provider/version, key authority, lifetime and original command recovery remain authoritative. Active means credential activation, not provider enablement. Unresolved outcomes disclose no successor projection. No plaintext, caller command ID, identity override, " + excluded + " or provider network exchange is accepted.",
		"security":    json.RawMessage(`[{"SSOProviderCredentialsRotateSession":[],"SSOProviderCredentialsRotateCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed redacted credential successor; ` + remains + `.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Malformed or unsupported request."}`),
			"403": json.RawMessage(`{"description":"Original cookie, origin, CSRF, credentials authority or reference denied."}`),
			"409": json.RawMessage(`{"description":"Original request conflict, provider state or stale expected version."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority unavailable or outcome unresolved; no successor projection."}`),
		},
	})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	cookie, err := json.Marshal(map[string]string{"type": "apiKey", "in": "cookie", "name": cookieName})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{
		{Name: "SSOProviderCredentialsRotateSession", Definition: cookie},
		{Name: "SSOProviderCredentialsRotateCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
