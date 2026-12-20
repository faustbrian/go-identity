package ssohttp

import identityhttp "github.com/faustbrian/go-identity/http"

func samlNoRelayACSWire() *identityhttp.WireOperation {
	return &identityhttp.WireOperation{Definition: []byte(`{
  "operationId":"identity.sso.saml-acs",
  "summary":"Complete a selected SP-initiated SAML sign-in without wire RelayState",
  "description":"This explicit linked-member profile forbids a RelayState form member and still requires the exact IdP HTTPS Origin and dedicated original frontchannel cookie. InResponseTo is only a bounded native lookup hint until the original request, installed trust and one-use state are verified. Only acknowledged fresh native settlement returns the normal session and synchronizer. Denial, replay or an unresolved result issues no session.",
  "parameters":[{"name":"provider_id","in":"path","required":true,"schema":{"type":"string","minLength":1,"maxLength":128}}],
  "requestBody":{"required":true,"content":{"application/x-www-form-urlencoded":{"schema":{"type":"object","additionalProperties":false,"required":["SAMLResponse"],"properties":{"SAMLResponse":{"type":"string","minLength":1,"maxLength":1048576}}}}}},
  "responses":{"303":{"description":"Original allowlisted success redirect, fresh session and CSRF cookies, and removal of the exact correlation cookie.","headers":{"Location":{"schema":{"type":"string","format":"uri"}},"Set-Cookie":{"schema":{"type":"string"}}}},"400":{"description":"Invalid form."},"403":{"description":"Callback denied."},"409":{"description":"Original callback conflict."},"429":{"description":"Provider quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}},"503":{"description":"Unavailable or unresolved; no redirect or cookie."}}
}`)}
}
