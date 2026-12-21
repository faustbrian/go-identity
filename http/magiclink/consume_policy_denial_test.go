package magiclinkhttp_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/session"
)

func TestConsumePolicyDenialPreservesClosedCodeAndExistingLocales(t *testing.T) {
	for code, cause := range map[string]error{"signup_disabled": magiclink.SignupDisabledError{}, "risk_denied": magiclink.RiskDeniedError{}} {
		for _, source := range []bool{false, true} {
			for _, localized := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/source-%t/localized-%t", code, source, localized), func(t *testing.T) {
					c, work, body := consumeFixture(t)
					if source {
						work.sourceError = cause
					}
					work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
						return magiclink.ConsumeResult{Outcome: identity.CommitOutcomeNotCommitted, Session: session.IssueResult{CommandID: r.CommandID, CommitOutcome: identity.CommitOutcomeNotCommitted}}, cause
					}
					if localized {
						c.Localization = consumeErrorLocalization(t)
					}
					handler, err := magiclinkhttp.NewConsumeHandler(c)
					if err != nil {
						t.Fatal(err)
					}
					request := consumeRequest(body)
					request.Header.Set("Accept-Language", "fi")
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					var reply magiclinkhttp.ConsumeResponse
					if response.Code != http.StatusForbidden || json.Unmarshal(response.Body.Bytes(), &reply) != nil || reply.Error != code || reply.SignedIn || reply.SessionID != "" || reply.ChallengeRequired {
						t.Fatal("authenticated policy refusal lost its closed public classification", response.Code, response.Body.String())
					}
					if len(response.Result().Cookies()) != 0 || response.Header().Get("Location") != "" || response.Header().Get("X-CSRF-Token") != "" || response.Header().Get("X-MFA-Token") != "" {
						t.Fatal("policy refusal disclosed transport credentials or redirect")
					}
					if localized && (response.Header().Get("Content-Language") != "fi" || !strings.Contains(response.Body.String(), `"message":"fi: denied"`)) {
						t.Fatal("additive policy code required replacing existing denial catalogs")
					}
					if source && work.calls != 0 {
						t.Fatal("source refusal entered consumption")
					}
				})
			}
		}
	}
}

func TestConsumePolicyDenialCannotEraseKnownCommitment(t *testing.T) {
	for _, cause := range []error{magiclink.SignupDisabledError{}, magiclink.RiskDeniedError{}} {
		c, work, body := consumeFixture(t)
		work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
			return magiclink.ConsumeResult{Outcome: identity.CommitOutcomeCommitted, Session: session.IssueResult{CommandID: r.CommandID, CommitOutcome: identity.CommitOutcomeCommitted}}, cause
		}
		handler, err := magiclinkhttp.NewConsumeHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, consumeRequest(body))
		var reply magiclinkhttp.ConsumeResponse
		if response.Code != http.StatusServiceUnavailable || json.Unmarshal(response.Body.Bytes(), &reply) != nil || reply.Error != "unavailable" || reply.CommitOutcome != "committed" || reply.SignedIn || len(response.Result().Cookies()) != 0 {
			t.Fatal("contradictory policy error erased an acknowledged commitment", response.Code, response.Body.String())
		}
	}
}
