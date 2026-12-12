package passwordhttp

import (
	"context"
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
)

// This consumer-owned port selects the same configured native signin owner;
// HTTP does not introduce a verifier, provider profile or alternate workflow.
type captchaSigninService interface {
	SigninWithCaptcha(context.Context, password.SigninRequest, []byte) (password.SigninResult, error)
}

func decodeSigninCaptcha(raw json.RawMessage) (string, error) {
	defer clear(raw)
	var token string
	// Keep the existing reset-request opaque provider-response policy: exact
	// nonempty input, bounded in UTF-8 bytes, without normalization.
	if len(raw) == 0 || json.Unmarshal(raw, &token) != nil || len(token) == 0 || len(token) > resetRequestCaptchaMaximumTokenBytes {
		return "", identityhttp.ErrInvalidInput
	}
	return token, nil
}
