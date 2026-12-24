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
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/otp"
)

type captchaSendOwner struct {
	*sendOwner
	tokens   []string
	locales  []string
	rejected error
}

func (s *captchaSendOwner) CaptchaRejected(err error) bool {
	return s.rejected != nil && errors.Is(err, s.rejected)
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
	rejection := errors.New("synthetic provider rejection")
	selected.rejected = rejection
	native.err, native.result = rejection, otp.SendResult{CommandID: native.result.CommandID, Outcome: identity.CommitOutcomeNotCommitted}
	definite := httptest.NewRecorder()
	handler.ServeHTTP(definite, sendBody(t, r, valid))
	var refused otphttp.SendResponse
	if definite.Code != http.StatusForbidden || json.Unmarshal(definite.Body.Bytes(), &refused) != nil || refused.Accepted || refused.Error != "captcha_rejected" || refused.CommitOutcome != "not_committed" || native.calls != 2 {
		t.Fatal("CAPTCHA rejection not reported as a retryable not-committed refusal", definite.Code)
	}
	// Another definite refusal (a journaled risk denial) is not a CAPTCHA
	// rejection: it is the final 403 denied, keeping its outcome.
	native.err = identity.ForbiddenError{}
	other := httptest.NewRecorder()
	handler.ServeHTTP(other, sendBody(t, r, valid))
	var otherOut otphttp.SendResponse
	if other.Code != http.StatusForbidden || json.Unmarshal(other.Body.Bytes(), &otherOut) != nil || otherOut.Error != "denied" || otherOut.CommitOutcome != "not_committed" || native.calls != 3 {
		t.Fatal("non-CAPTCHA refusal reported as a CAPTCHA rejection", other.Code)
	}
	native.err, native.result = errors.New("synthetic denial"), otp.SendResult{}
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, sendBody(t, r, valid))
	if denied.Code != http.StatusServiceUnavailable || native.calls != 4 || len(selected.tokens) != 4 {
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
	if extra.Code != http.StatusBadRequest || native.calls != 4 {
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

func TestEmailSigninSendCaptchaLocalizesDefiniteRefusal(t *testing.T) {
	c, native, r := sendFixture(t)
	rejection := errors.New("synthetic provider rejection")
	c.Captcha = &captchaSendOwner{sendOwner: native, rejected: rejection}
	if _, err := otphttp.NewEmailSigninSendHandlerWithLocalization(c, sendLocalization(t)); err == nil {
		t.Fatal("selected CAPTCHA localization accepted catalogs without identity.otp.send.captcha_rejected")
	}
	config := otphttp.SendLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "conflict", "in_progress", "rejected", "denied", "captcha_rejected"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.otp.send." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	handler, err := otphttp.NewEmailSigninSendHandlerWithLocalization(c, config)
	if err != nil {
		t.Fatal(err)
	}
	native.err, native.result = rejection, otp.SendResult{CommandID: native.result.CommandID, Outcome: identity.CommitOutcomeNotCommitted}
	request := sendBody(t, r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de","captchaToken":"synthetic-response"}`)
	request.Header.Set("Accept-Language", "fi")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	var out struct {
		otphttp.SendResponse
		Message string `json:"message"`
	}
	if w.Code != http.StatusForbidden || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "captcha_rejected" || out.Message != "fi: captcha_rejected" || w.Header().Get("Content-Language") != "fi" {
		t.Fatal("selected CAPTCHA refusal was not localized", w.Code, w.Body.String())
	}
	if _, err := otphttp.NewEmailSigninSendHandlerWithLocalization(func() otphttp.EmailSigninSendConfig { u := c; u.Captcha = nil; return u }(), sendLocalization(t)); err != nil {
		t.Fatal("unselected localization now requires the CAPTCHA code", err)
	}
}
