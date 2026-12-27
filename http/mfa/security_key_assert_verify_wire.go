package mfahttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

const securityKeyAssertVerifyOperation = "identity.mfa.security-key-assert-verify"

// securityKeyAssertVerifyWire is the closed contract of the security-key
// login completion route; it shares the password MFA completion responses.
func securityKeyAssertVerifyWire(c SecurityKeyAssertVerifyConfig) (*identityhttp.WireOperation, error) {
	wire := totpWire(TOTPVerifyConfig{CallbackURL: c.CallbackURL, Origin: c.Origin, LogoutCSRFCookie: c.LogoutCSRFCookie})
	var definition map[string]any
	if err := json.Unmarshal(wire.Definition, &definition); err != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	definition["operationId"] = securityKeyAssertVerifyOperation
	definition["description"] = "Password-origin security-key login completion. Exact original continuation, flow/device cookies, HTTPS, Origin and callback are required. The native owner verifies the assertion against the account's one confirmed security key."
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := body["properties"].(map[string]any)
	properties["continuationID"] = properties["challengeID"]
	properties["ceremonyID"] = properties["challengeID"]
	properties["credential"] = map[string]any{"type": "object", "description": "WebAuthn assertion (PublicKeyCredential JSON) for the options ceremony; the native WebAuthn owner parses and verifies it."}
	for _, name := range []string{"challengeID", "factorID", "code", "trustDevice"} {
		delete(properties, name)
	}
	body["required"] = []string{"commandID", "preAuthID", "continuationID", "token", "ceremonyID", "credential", "callbackURL"}
	encoded, err := json.Marshal(definition)
	if err != nil {
		return nil, err
	}
	wire.Definition = encoded
	return wire, nil
}
