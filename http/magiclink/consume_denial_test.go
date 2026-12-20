package magiclinkhttp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

func TestConsumeNativeDenialIsForbiddenNotUnavailable(t *testing.T) {
	for _, source := range []bool{true, false} {
		name := "consume"
		if source {
			name = "source"
		}
		t.Run(name, func(t *testing.T) {
			config, native, body := consumeFixture(t)
			denial := errors.Join(errors.New("synthetic private native diagnostic"), identity.ForbiddenError{})
			if source {
				native.sourceError = denial
			} else {
				native.result = func(magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
					return magiclink.ConsumeResult{}, denial
				}
			}
			handler, err := magiclinkhttp.NewConsumeHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, consumeRequest(body))
			var out magiclinkhttp.ConsumeResponse
			if response.Code != http.StatusForbidden || json.Unmarshal(response.Body.Bytes(), &out) != nil || out.Error != "denied" {
				t.Fatal("native denial was not a bounded forbidden response", response.Code)
			}
			if out.SignedIn || out.SessionID != "" || out.ChallengeRequired || len(response.Result().Cookies()) != 0 {
				t.Fatal("native denial exposed authentication or continuation custody")
			}
			if response.Header().Get("X-CSRF-Token") != "" || response.Header().Get("X-MFA-Token") != "" || response.Header().Get("Retry-After") != "" {
				t.Fatal("native denial exposed a credential or retry hint")
			}
			if source && (native.reads != 1 || native.calls != 0 || out.CommitOutcome != "none") {
				t.Fatal("source denial entered consumption or fabricated an attempt outcome")
			}
			if !source && (native.calls != 1 || out.CommitOutcome != "unknown") {
				t.Fatal("consuming denial retried or fabricated a durable outcome")
			}
		})
	}
}
