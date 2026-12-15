package anonymoushttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// The native anonymous.CaptchaSigninIssuer contract bounds the unnormalized
// provider response to 8192 bytes before verification or intent hashing.
const signinCaptchaMaximumTokenBytes = 8192

func decodeSigninCaptcha(raw json.RawMessage) ([]byte, error) {
	var token string
	if json.Unmarshal(raw, &token) != nil || len(token) == 0 || len(token) > signinCaptchaMaximumTokenBytes {
		return nil, identityhttp.ErrInvalidInput
	}
	return []byte(token), nil
}
