package phonehttp

import (
	"encoding/json"
	"net/http"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
)

// The original Send owns number, purpose and remember policy. This closed
// transport shape cannot replace any of those bindings or create a retry key.
func decodeSignupVerifyBody(decoder *identityhttp.RequestDecoder, r *http.Request, bearer bearerauth.BearerCredential) (signupVerifyInput, error) {
	var out signupVerifyInput
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil {
		return out, err
	}
	var flowID, sendID, code string
	if !closedFields(fields, map[string]any{"flowID": &flowID, "sendCommandID": &sendID, "code": &code}) {
		return out, identityhttp.ErrInvalidInput
	}
	id, err := identity.ParsePreAuthTransactionID(flowID)
	if err != nil {
		return out, identityhttp.ErrInvalidInput
	}
	out.send, err = identity.ParseCommandID(sendID)
	if err != nil {
		return signupVerifyInput{}, identityhttp.ErrInvalidInput
	}
	out.flow, err = otp.NewPreAuthSendFlow(id, bearer)
	if err != nil {
		return signupVerifyInput{}, identityhttp.ErrInvalidInput
	}
	if len(code) > 128 {
		return signupVerifyInput{}, identityhttp.ErrInvalidInput
	}
	out.code, err = auth.NewOneTimeCode(code)
	if err != nil {
		return signupVerifyInput{}, identityhttp.ErrInvalidInput
	}
	return out, nil
}
