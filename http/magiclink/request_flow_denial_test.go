package magiclinkhttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

// flowDeniedWork refuses the request's browser flow before any command
// exists, as the native owner does for an unknown, foreign or mismatched flow.
type flowDeniedWork struct{ *work }

func (s flowDeniedWork) Request(_ context.Context, r magiclink.RequestRequest) (magiclink.RequestResult, error) {
	s.calls++
	s.last = r
	return magiclink.RequestResult{}, fmt.Errorf("request flow: %w", magiclink.FlowRefusedError{})
}

// postKeyForbiddenWork answers an unjournaled ForbiddenError with no result,
// as an owner does after the request's key is reserved, for example when the
// tenant directory is disabled during feature admission.
type postKeyForbiddenWork struct{ *work }

func (s postKeyForbiddenWork) Request(_ context.Context, r magiclink.RequestRequest) (magiclink.RequestResult, error) {
	s.calls++
	s.last = r
	return magiclink.RequestResult{}, fmt.Errorf("feature admission: %w", identity.ForbiddenError{})
}

func TestRequestRefusedFlowIsDefiniteDenialNotOutage(t *testing.T) {
	for _, localized := range []bool{false, true} {
		t.Run(fmt.Sprintf("localized-%t", localized), func(t *testing.T) {
			c, w := fixture(t)
			c.Service = flowDeniedWork{w}
			if localized {
				config := requestErrorLocalization(t)
				c.Localization = &config
			}
			h, err := magiclinkhttp.NewRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, request(body))
			var reply magiclinkhttp.RequestResponse
			if out.Code != http.StatusForbidden || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Accepted || reply.Error != "denied" || reply.CommitOutcome != "none" || reply.CommandID != w.last.CommandID || w.calls != 1 {
				t.Fatal("a refused browser flow was not a definite non-committing denial", out.Code, out.Body.String())
			}
			if out.Header().Get("Retry-After") != "" {
				t.Fatal("a refused browser flow invited a retry")
			}
			var document map[string]json.RawMessage
			if json.Unmarshal(out.Body.Bytes(), &document) != nil {
				t.Fatal("invalid public error JSON")
			}
			if localized {
				var message string
				if json.Unmarshal(document["message"], &message) != nil || message != "The request could not be completed: denied" || out.Header().Get("Content-Language") != "en" {
					t.Fatal("refused flow did not use the existing denial catalog")
				}
			} else if _, present := document["message"]; present || out.Header().Get("Content-Language") != "" {
				t.Fatal("unselected localization changed machine-only response")
			}
			assertRequestErrorCustody(t, out)
		})
	}
}

// Only the typed pre-command refusal is definite: a plain ForbiddenError with
// no result may have a live lease, so its outcome stays unknown.
func TestRequestPlainForbiddenStaysUnknown(t *testing.T) {
	c, w := fixture(t)
	c.Service = postKeyForbiddenWork{w}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	h.ServeHTTP(out, request(body))
	var reply magiclinkhttp.RequestResponse
	if out.Code != http.StatusServiceUnavailable || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Accepted || reply.Error != "unavailable" || reply.CommitOutcome != "unknown" || w.calls != 1 {
		t.Fatal("a post-key forbidden answer was reported as a definite refusal", out.Code, out.Body.String())
	}
	assertRequestErrorCustody(t, out)
}

// A ForbiddenError beside a known commitment must not erase it.
func TestRequestForbiddenCannotEraseKnownCommitment(t *testing.T) {
	c, w := fixture(t)
	w.failure = identity.ForbiddenError{}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	h.ServeHTTP(out, request(body))
	var reply magiclinkhttp.RequestResponse
	if out.Code != http.StatusServiceUnavailable || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Accepted || reply.Error != "unavailable" || reply.CommitOutcome != "committed" || w.outcome != identity.CommitOutcomeCommitted {
		t.Fatal("contradictory forbidden error erased an acknowledged commitment", out.Code, out.Body.String())
	}
}
