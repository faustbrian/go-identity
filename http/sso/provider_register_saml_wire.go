package ssohttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerRegisterSAMLWire(cookieName string) *identityhttp.WireOperation {
	const configuration = `{"type":"object","additionalProperties":false,"required":["entityID","redirectEndpoint","signingCertificates"],"properties":{"entityID":{"type":"string","minLength":1,"maxLength":1024,"description":"Exact HTTPS or URN IdP entity identifier."},"redirectEndpoint":{"type":"string","minLength":1,"maxLength":2048,"pattern":"^https://","description":"Exact IdP HTTP-Redirect endpoint. Fixed non-SAML query fields are allowed; signed binding fields, user information and fragments are forbidden. Never fetched."},"signingCertificates":{"type":"array","minItems":1,"maxItems":5,"uniqueItems":true,"items":{"type":"string","minLength":4,"maxLength":87384,"contentEncoding":"base64","description":"Canonical padded standard-base64 DER certificate, 1..65536 decoded bytes. Native DER and signature-profile validation remains required."}}}}`
	const claim = `{"type":"string","maxLength":128,"pattern":"^[!-~]*$"}`
	const mapping = `{"type":"object","additionalProperties":false,"required":["version","subjectClaim"],"properties":{"version":` + directoryWireVersion + `,"subjectClaim":` + directoryWireProvider + `,"emailClaim":` + claim + `,"verifiedEmailClaim":` + claim + `,"displayNameClaim":` + claim + `}}`
	const domains = `{"type":"array","minItems":1,"maxItems":128,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":253,"description":"Exact canonical ASCII domain; a pending requirement, not proof of ownership."}}`
	const metadata = `{"type":"string","minLength":1,"maxLength":1048576,"description":"Submitted IdP SAML 2.0 metadata document (one EntityDescriptor) as UTF-8 XML, at most 1 MiB and within the deployment's request body limit. Its own SHA-256 and declared entityID are the approval; the imported IdP fields and that digest are stored. Never fetched."}`
	const body = `{"type":"object","additionalProperties":false,"required":["domains","mapping"],"oneOf":[{"required":["configuration"]},{"required":["idpMetadata"]}],"properties":{"configuration":` + configuration + `,"idpMetadata":` + metadata + `,"domains":` + domains + `,"mapping":` + mapping + `}}`
	const spMetadata = `{"type":"object","additionalProperties":false,"required":["entityID","assertionConsumerURL"],"properties":{"entityID":{"type":"string","pattern":"^https://","description":"Deployment SP origin plus /saml2/{providerID}/metadata; an identity location, not signed XML."},"assertionConsumerURL":{"type":"string","pattern":"^https://","description":"Deployment SP origin plus /saml2/{providerID}/acs; registration does not install or enable a callback."}}}`
	const result = `{"type":"object","additionalProperties":false,"required":["providerID","version","enabled","mappingVersion","verificationRequirementCount","completion","spMetadata"],"properties":{"providerID":` + directoryWireProvider + `,"version":{"const":1},"enabled":{"const":false},"mappingVersion":` + directoryWireVersion + `,"verificationRequirementCount":{"type":"integer","minimum":1,"maximum":128},"completion":` + directoryWireCompletion + `,"spMetadata":` + spMetadata + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": providerRegisterSAMLOperation,
		"summary":     "Register one disabled SAML provider from explicit IdP configuration or a submitted IdP metadata document in the trusted organization",
		"description": "Requires the original same-origin primary session cookie, separate synchronizer, current native org:sso-write authority, shared admin quota and exactly one Idempotency-Key. Preserve the complete original input and key on retry. Exactly one of bounded explicit IdP configuration or a submitted IdP metadata document is accepted; a document is imported with its own digest and declared entity and that digest is pinned. Native registration validates the certificates and stores pending domain requirements. The SP entity/ACS locations derive exclusively from deployment configuration and the validated native provider ID. They do not imply signed metadata, an installed callback or enabled sign-in. No metadata fetch, private key, signer, domain proof, enablement or callback operation is selected. Denied and unresolved outcomes disclose no success projection.",
		"security":    json.RawMessage(`[{"SSOProviderRegisterSAMLSession":[],"SSOProviderRegisterSAMLCSRF":[]}]`),
		"parameters":  json.RawMessage(`[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256}}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"Original committed disabled provider, pending domain requirements and deployment-bound SP identity/ACS locations.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid, duplicate, unsupported or out-of-bound explicit input."}`),
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization or native authorization denied."}`),
			"409": json.RawMessage(`{"description":"Conflicting original keyed request or provider registration."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority unavailable or outcome unresolved; no success projection."}`),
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
		{Name: "SSOProviderRegisterSAMLSession", Definition: cookie},
		{Name: "SSOProviderRegisterSAMLCSRF", Definition: json.RawMessage(`{"type":"apiKey","in":"header","name":"X-CSRF-Token"}`)},
	}}
}
