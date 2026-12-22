package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerUpdateWire(cookieName string, samlSelected bool) *identityhttp.WireOperation {
	const oidcEndpoint = `{"type":"string","minLength":1,"maxLength":4096,"pattern":"^https://"}`
	const oauth2Endpoint = `{"type":"string","minLength":1,"maxLength":2048,"pattern":"^https://"}`
	const claim = `{"type":"string","maxLength":128,"pattern":"^[!-~]*$"}`
	const version = `{"type":"integer","minimum":1,"maximum":18446744073709551614}`
	const oidc = `{"type":"object","additionalProperties":false,"required":["protocol","issuer","authorizationEndpoint","tokenEndpoint","jwksURI"],"properties":{"protocol":{"const":"oidc"},"issuer":{"type":"string","minLength":1,"maxLength":2048,"pattern":"^https://"},"authorizationEndpoint":` + oidcEndpoint + `,"tokenEndpoint":` + oidcEndpoint + `,"jwksURI":` + oidcEndpoint + `}}`
	const oauth2 = `{"type":"object","additionalProperties":false,"required":["protocol","authorizationEndpoint","tokenEndpoint","identityEndpoint"],"properties":{"protocol":{"const":"oauth2"},"authorizationEndpoint":` + oauth2Endpoint + `,"tokenEndpoint":` + oauth2Endpoint + `,"identityEndpoint":` + oauth2Endpoint + `,"revocationEndpoint":` + oauth2Endpoint + `}}`
	const mapping = `{"type":"object","additionalProperties":false,"required":["version","subjectClaim"],"properties":{"version":` + directoryWireVersion + `,"subjectClaim":` + directoryWireProvider + `,"emailClaim":` + claim + `,"verifiedEmailClaim":` + claim + `,"displayNameClaim":` + claim + `}}`
	const saml = `{"type":"object","additionalProperties":false,"required":["protocol","redirectEndpoint"],"properties":{"protocol":{"const":"saml"},"redirectEndpoint":{"type":"string","minLength":1,"maxLength":2048,"pattern":"^https://","description":"Exact IdP HTTP-Redirect endpoint; entity ID, pinned certificates and keys are unchanged."}}}`
	profiles, selection := oidc+`,`+oauth2, "Only explicit static OIDC/OAuth2 endpoints and flat attribute mappings are selected; no discovery, credentials, proof-policy, enablement, SAML, rotation or protocol migration is accepted."
	if samlSelected {
		profiles += `,` + saml
		selection = "Only explicit static OIDC/OAuth2 endpoints, a SAML IdP Redirect endpoint and flat attribute mappings are selected; no discovery, credentials, certificates, entity change, proof-policy, enablement, rotation or protocol migration is accepted."
	}
	body := `{"type":"object","additionalProperties":false,"required":["providerID","expectedVersion","configuration","mapping"],"properties":{"providerID":` + directoryWireProvider + `,"expectedVersion":` + version + `,"configuration":{"oneOf":[` + profiles + `]},"mapping":` + mapping + `}}`
	const result = `{"type":"object","additionalProperties":false,"required":["providerID","version","mappingVersion","completion"],"properties":{"providerID":` + directoryWireProvider + `,"version":` + directoryWireVersion + `,"mappingVersion":` + directoryWireVersion + `,"completion":` + directoryWireCompletion + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": providerUpdateOperation,
		"summary":     "Update non-secret static configuration of a disabled provider",
		"description": "Requires original same-origin session cookie and synchronizer, current organization org:sso-write authority, shared admin quota and exactly one Idempotency-Key. Preserve the complete original request and key on retry. Organization is trusted owner configuration, not a request selector. Native current provider/mapping versions and immutable issuer/subject policy are enforced. " + selection + " Unresolved outcomes disclose no provider projection.",
		"security":    json.RawMessage(`[{"SSOProviderUpdateSession":[],"SSOProviderUpdateCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed safe provider projection.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid or unsupported request."}`),
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization or native authorization denied."}`),
			"409": json.RawMessage(`{"description":"Original request conflict, provider state or stale expected version."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority unavailable or outcome unresolved; no provider projection."}`),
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
		{Name: "SSOProviderUpdateSession", Definition: cookie},
		{Name: "SSOProviderUpdateCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
