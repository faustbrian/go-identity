package otphttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
)

type captchaSendOwner struct {
	*sendOwner
	tokens  []string
	locales []string
}

func (s *captchaSendOwner) SendWithLocalesAndCaptcha(ctx context.Context, r otp.SendRequest, locales []string, token []byte) (otp.SendResult, error) {
	s.tokens = append(s.tokens, string(token))
	s.locales = slices.Clone(locales)
	return s.sendOwner.Send(ctx, r)
}

func sendBody(t *testing.T, r *http.Request, body string) *http.Request {
	t.Helper()
	clone := r.Clone(r.Context())
	clone.Body = io.NopCloser(bytes.NewReader([]byte(body)))
	clone.ContentLength = int64(len(body))
	return clone
}

func TestEmailSigninSendCaptchaRequiresTokenAndNeverFallsBack(t *testing.T) {
	c, native, r := sendFixture(t)
	selected := &captchaSendOwner{sendOwner: native}
	c.Captcha = selected
	handler, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`,
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de","captchaToken":""}`,
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de","captchaToken":null}`,
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de","captchaToken":7}`,
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de","captchaToken":"` + string(bytes.Repeat([]byte("a"), 8193)) + `"}`,
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, sendBody(t, r, body))
		if w.Code != http.StatusBadRequest || native.calls != 0 {
			t.Fatal("missing or malformed CAPTCHA reached native send", w.Code)
		}
	}
	valid := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de","captchaToken":"synthetic-response"}`
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, sendBody(t, r, valid))
	var out otphttp.SendResponse
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Accepted || native.calls != 1 || !slices.Equal(selected.tokens, []string{"synthetic-response"}) || len(selected.locales) != 0 {
		t.Fatal("selected CAPTCHA send not consumed once", w.Code)
	}
	if bytes.Contains(w.Body.Bytes(), []byte("synthetic-response")) {
		t.Fatal("provider response echoed")
	}
	native.err, native.result = identity.ForbiddenError{}, otp.SendResult{CommandID: native.result.CommandID, Outcome: identity.CommitOutcomeNotCommitted}
	definite := httptest.NewRecorder()
	handler.ServeHTTP(definite, sendBody(t, r, valid))
	var refused otphttp.SendResponse
	if definite.Code != http.StatusForbidden || json.Unmarshal(definite.Body.Bytes(), &refused) != nil || refused.Accepted || refused.Error != "denied" || refused.CommitOutcome != "not_committed" || native.calls != 2 {
		t.Fatal("definite CAPTCHA denial not reported as a retryable not-committed refusal", definite.Code)
	}
	native.err, native.result = errors.New("synthetic denial"), otp.SendResult{}
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, sendBody(t, r, valid))
	if denied.Code != http.StatusServiceUnavailable || native.calls != 3 || len(selected.tokens) != 3 {
		t.Fatal("CAPTCHA denial fell back to ordinary send", denied.Code)
	}
	feature, err := otphttp.NewEmailSigninSendFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Required   []string
					Properties map[string]struct{ WriteOnly bool }
				}
			}
		}
	}
	if err := json.Unmarshal(feature.Operations()[0].Wire.Definition, &wire); err != nil {
		t.Fatal(err)
	}
	schema := wire.RequestBody.Content["application/json"].Schema
	if !slices.Contains(schema.Required, "captchaToken") || !schema.Properties["captchaToken"].WriteOnly {
		t.Fatal("selected send wire lost its required secret token")
	}
	c.Captcha = nil
	ordinary, err := otphttp.NewEmailSigninSendFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ordinary.Operations()[0].Wire.Definition, []byte("captchaToken")) {
		t.Fatal("unselected send wire changed")
	}
	plain, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	extra := httptest.NewRecorder()
	plain.ServeHTTP(extra, sendBody(t, r, valid))
	if extra.Code != http.StatusBadRequest || native.calls != 3 {
		t.Fatal("unselected send accepted a CAPTCHA token")
	}
}

func TestEmailSigninSendCaptchaRejectsNilOwner(t *testing.T) {
	c, _, _ := sendFixture(t)
	var missing *captchaSendOwner
	c.Captcha = missing
	if _, err := otphttp.NewEmailSigninSendHandler(c); err == nil {
		t.Fatal("nil CAPTCHA owner selected")
	}
}
