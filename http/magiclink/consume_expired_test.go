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

func TestConsumeAuthenticatedExpiryIsCredentialFree(t *testing.T) {
	for _, source := range []bool{true, false} {
		name := "consume"
		if source {
			name = "source"
		}
		t.Run(name, func(t *testing.T) {
			config, native, body := consumeFixture(t)
			if source {
				native.sourceError = magiclink.ExpiredError{}
			} else {
				native.result = func(magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
					return magiclink.ConsumeResult{}, magiclink.ExpiredError{}
				}
			}
			handler, err := magiclinkhttp.NewConsumeHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, consumeRequest(body))
			var out magiclinkhttp.ConsumeResponse
			if response.Code != http.StatusGone || json.Unmarshal(response.Body.Bytes(), &out) != nil || out.Error != "expired" {
				t.Fatal("authenticated original expiry lost its stable classification", response.Code)
			}
			if out.SignedIn || out.SessionID != "" || out.ChallengeRequired || len(response.Result().Cookies()) != 0 || response.Header().Get("X-CSRF-Token") != "" || response.Header().Get("X-MFA-Token") != "" || response.Header().Get("Retry-After") != "" {
				t.Fatal("expired original exposed authentication or retry custody")
			}
			if source && (native.reads != 1 || native.calls != 0 || out.CommitOutcome != "none") {
				t.Fatal("expired admission entered consumption")
			}
			if !source && (native.calls != 1 || out.CommitOutcome != "unknown") {
				t.Fatal("expired native call fabricated commitment")
			}
		})
	}
}

func TestConsumeBindingDenialTakesPrecedenceOverExpiry(t *testing.T) {
	config, native, body := consumeFixture(t)
	native.sourceError = errors.Join(magiclink.ExpiredError{}, identity.ForbiddenError{})
	handler, err := magiclinkhttp.NewConsumeHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, consumeRequest(body))
	var out magiclinkhttp.ConsumeResponse
	if json.Unmarshal(response.Body.Bytes(), &out) != nil || response.Code != http.StatusForbidden || out.Error != "denied" {
		t.Fatal("binding denial became an expiry oracle", response.Code, out.Error)
	}
}

func TestConsumeAuthenticatedExpiryUsesSelectedPublicMessage(t *testing.T) {
	config, native, body := consumeFixture(t)
	config.Localization = consumeErrorLocalization(t)
	native.sourceError = magiclink.ExpiredError{}
	handler, err := magiclinkhttp.NewConsumeHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	request := consumeRequest(body)
	request.Header.Set("Accept-Language", "fi")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	out := consumeErrorBody(t, response)
	if response.Code != http.StatusGone || out["error"] != "expired" || out["message"] != "fi: expired" || out["commitOutcome"] != "none" || response.Header().Get("Content-Language") != "fi" || response.Header().Get("Cache-Control") != "no-store" || len(response.Result().Cookies()) != 0 || native.calls != 0 {
		t.Fatal("localized expiry changed the closed original admission outcome")
	}
}
