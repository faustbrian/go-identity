package otphttp

import (
	"encoding/json"
	"errors"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
)

func TestEmailOTPInternalStateAndPipelineRefuse(t *testing.T) {
	var state emailVerificationHTTPState
	if data, err := json.Marshal(state); err == nil || data != nil {
		t.Fatal("email OTP request state serialized")
	}
	if data, err := state.MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) || data != nil {
		t.Fatal("email OTP request state text-serialized")
	}
	for _, p := range []*emailVerificationPipeline{nil, {}} {
		if h, err := p.WithOperationMiddleware(nil); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an empty email OTP pipeline was rebound", err)
		}
	}
}
