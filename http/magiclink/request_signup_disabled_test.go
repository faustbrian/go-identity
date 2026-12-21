package magiclinkhttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

type signupDisabledWork struct{ *work }

func (s signupDisabledWork) Request(_ context.Context, r magiclink.RequestRequest) (magiclink.RequestResult, error) {
	s.calls++
	s.last = r
	return magiclink.RequestResult{}, fmt.Errorf("request policy: %w", magiclink.SignupDisabledError{})
}

func TestRequestSignupDisabledCannotEraseKnownCommitment(t *testing.T) {
	c, w := fixture(t)
	w.failure = magiclink.SignupDisabledError{}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	h.ServeHTTP(out, request(strings.Replace(body, "signin-only", "signup-if-allowed", 1)))
	var reply magiclinkhttp.RequestResponse
	if out.Code != http.StatusServiceUnavailable || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Accepted || reply.Error != "unavailable" || reply.CommitOutcome != "committed" || w.outcome != identity.CommitOutcomeCommitted {
		t.Fatal("contradictory typed error erased an acknowledged commitment", out.Code, out.Body.String())
	}
}

func TestRequestSigninCannotBorrowSignupDisabledClassification(t *testing.T) {
	c, w := fixture(t)
	c.Service = signupDisabledWork{w}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	h.ServeHTTP(out, request(body))
	var reply magiclinkhttp.RequestResponse
	if out.Code != http.StatusServiceUnavailable || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Accepted || reply.Error != "unavailable" || reply.CommitOutcome != "unknown" {
		t.Fatal("signin-only borrowed the signup policy classification", out.Code, out.Body.String())
	}
	assertRequestErrorCustody(t, out)
}

func TestRequestSignupDisabledIsPolicyDenialNotOutage(t *testing.T) {
	for _, localized := range []bool{false, true} {
		t.Run(fmt.Sprintf("localized-%t", localized), func(t *testing.T) {
			c, w := fixture(t)
			c.Service = signupDisabledWork{w}
			if localized {
				config := requestErrorLocalization(t)
				c.Localization = &config
			}
			h, err := magiclinkhttp.NewRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, request(strings.Replace(body, "signin-only", "signup-if-allowed", 1)))
			var reply magiclinkhttp.RequestResponse
			if out.Code != http.StatusForbidden || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Accepted || reply.Error != "signup_disabled" || reply.CommitOutcome != "none" || reply.CommandID != w.last.CommandID || w.calls != 1 || w.last.Intent != magiclink.SignupIfAllowed {
				t.Fatal("disabled signup lost its non-committing public policy classification", out.Code, out.Body.String())
			}
			if out.Header().Get("Cache-Control") != "no-store" || len(out.Result().Cookies()) != 0 || out.Header().Get("Location") != "" || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("disabled signup delivered credentials or redirect")
			}
			var document map[string]json.RawMessage
			if json.Unmarshal(out.Body.Bytes(), &document) != nil {
				t.Fatal("invalid public error JSON")
			}
			if localized {
				var message string
				if json.Unmarshal(document["message"], &message) != nil || message != "The request could not be completed: denied" || out.Header().Get("Content-Language") != "en" {
					t.Fatal("existing denial catalog did not retain its selected text")
				}
			} else if _, present := document["message"]; present || out.Header().Get("Content-Language") != "" {
				t.Fatal("unselected localization changed machine-only response")
			}
			assertRequestErrorCustody(t, out)
		})
	}
}
