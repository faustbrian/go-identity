package magiclinkhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

// Only the native request boundary is replaced; browser, decoder, rate and
// documented-route composition run through their real transport owners.
type requestCaptchaWork struct {
	*work
	captchaCalls, ordinaryCalls int
	token                       string
	borrowed                    []byte
	cancel                      context.CancelFunc
	conflict                    bool
	rejected                    error
	refusal                     error
	refusalWait                 time.Duration
}

func (s *requestCaptchaWork) CaptchaRejected(err error) bool {
	return s.rejected != nil && errors.Is(err, s.rejected)
}

func (s *requestCaptchaWork) RiskRefusal(err error) (time.Duration, bool) {
	if s.refusal == nil || !errors.Is(err, s.refusal) {
		return 0, false
	}
	return s.refusalWait, true
}

var _ magiclink.CaptchaRequester = (*requestCaptchaWork)(nil)

func (s *requestCaptchaWork) Request(ctx context.Context, r magiclink.RequestRequest) (magiclink.RequestResult, error) {
	s.ordinaryCalls++
	return s.work.Request(ctx, r)
}

func (s *requestCaptchaWork) RequestWithCaptcha(ctx context.Context, r magiclink.CaptchaRequest) (magiclink.RequestResult, error) {
	s.captchaCalls++
	s.token, s.borrowed = string(r.CaptchaToken), r.CaptchaToken
	if r.Validate() != nil {
		panic("invalid selected magic-link request entered native work")
	}
	out, err := s.work.Request(ctx, r.Request)
	if s.cancel != nil {
		s.cancel()
	}
	if s.conflict {
		return magiclink.RequestResult{}, identity.ConflictError{}
	}
	return out, err
}

func requestCaptchaFixture(t *testing.T) (magiclinkhttp.RequestConfig, *requestCaptchaWork) {
	t.Helper()
	c, w := fixture(t)
	native := &requestCaptchaWork{work: w}
	c.Service = native
	c.Network.Limits.MaximumBodyBytes = 16 << 10
	c.Network.Limits.MaximumDecodedBytes = 16 << 10
	return c, native
}

func requestCaptchaBody(field string) string {
	return strings.TrimSuffix(body, "}") + field + "}"
}

func requestCaptchaDocument(t *testing.T, c magiclinkhttp.RequestConfig, selected bool) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	config := magiclinkhttp.FeatureConfig{Request: &c}
	var feature identityhttp.Feature
	var err error
	if selected {
		feature, err = magiclinkhttp.NewFeatureWithRequestCaptcha(config)
	} else {
		feature, err = magiclinkhttp.NewFeature(config)
	}
	if err != nil || feature.ID() != "identity/magiclink" {
		t.Fatal("magic-link CAPTCHA feature construction", err)
	}
	h, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Magic-link CAPTCHA", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(document.Operations()) != 1 {
		t.Fatal("magic-link CAPTCHA documented composition", err)
	}
	return h, document
}

func TestRequestCaptchaDispatchPreservesOriginalInputAndOutcome(t *testing.T) {
	const token = " synthetic-magic-link-provider-response \t"
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"committed", "unknown", "conflict", "in-progress", "not-committed", "captcha-rejected", "refused-other", "risk-denied", "risk-throttled", "committed-error", "panic", "canceled", "changed-keyed-intent"} {
		t.Run(mode, func(t *testing.T) {
			c, native := requestCaptchaFixture(t)
			c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			wantStatus, wantOutcome := http.StatusServiceUnavailable, "unknown"
			switch mode {
			case "committed":
				wantStatus, wantOutcome = http.StatusOK, "committed"
			case "unknown":
				native.outcome = identity.CommitOutcomeUnknown
				wantStatus = http.StatusAccepted
			case "conflict":
				native.outcome = identity.CommitOutcomeConflict
				wantStatus, wantOutcome = http.StatusConflict, "conflict"
			case "in-progress":
				native.outcome = identity.CommitOutcomeInProgress
				wantStatus, wantOutcome = http.StatusAccepted, "in_progress"
			case "not-committed":
				native.outcome = identity.CommitOutcomeNotCommitted
				wantStatus, wantOutcome = http.StatusForbidden, "not_committed"
			case "captcha-rejected":
				native.outcome = identity.CommitOutcomeNotCommitted
				native.rejected = errors.New("synthetic provider rejection")
				native.failure = native.rejected
				wantStatus, wantOutcome = http.StatusForbidden, "not_committed"
			case "refused-other":
				// A refusal the owner does not classify as a CAPTCHA rejection
				// keeps the generic failure.
				native.outcome = identity.CommitOutcomeNotCommitted
				native.rejected = errors.New("synthetic provider rejection")
				native.failure = errors.New("synthetic private failure")
				wantOutcome = "not_committed"
			case "risk-denied", "risk-throttled":
				// A journaled risk refusal is final for the key.
				native.outcome = identity.CommitOutcomeNotCommitted
				native.refusal = errors.New("synthetic risk refusal")
				native.failure = native.refusal
				wantStatus, wantOutcome = http.StatusForbidden, "not_committed"
				if mode == "risk-throttled" {
					native.refusalWait, wantStatus = 42*time.Second, http.StatusTooManyRequests
				}
			case "committed-error":
				native.failure = errors.New("synthetic private failure")
				wantOutcome = "committed"
			case "panic":
				native.panicCall = true
			case "canceled":
				wantOutcome = "committed"
			case "changed-keyed-intent":
				c.DeliveryLocale = nil
				native.conflict = true
				wantStatus, wantOutcome = http.StatusConflict, "conflict"
			}
			handler, _ := requestCaptchaDocument(t, c, true)
			r := request(requestCaptchaBody(`,"captchaToken":` + string(encoded)))
			r.Header.Set("Accept-Language", "fi")
			if mode == "canceled" {
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				native.cancel = cancel
				r = r.WithContext(ctx)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			var ack magiclinkhttp.RequestResponse
			if response.Code != wantStatus || json.Unmarshal(response.Body.Bytes(), &ack) != nil || ack.Accepted != (mode == "committed") || ack.CommitOutcome != wantOutcome || ack.CommandID != "AQEBAQEBAQEBAQEBAQEBAQ" {
				t.Fatalf("selected native outcome: status=%d outcome=%q, want %d/%s", response.Code, ack.CommitOutcome, wantStatus, wantOutcome)
			}
			if (mode == "captcha-rejected") != strings.Contains(response.Body.String(), `"captcha_rejected"`) {
				t.Fatal("CAPTCHA rejection code did not follow the owner's classification", response.Body.String())
			}
			wantError, wantRetry := map[string]string{"risk-denied": "denied", "risk-throttled": "rate_limited"}[mode], map[string]string{"risk-throttled": "42"}[mode]
			if wantError != "" && (ack.Error != wantError || response.Header().Get("Retry-After") != wantRetry) {
				t.Fatal("risk refusal did not follow the owner's classification", response.Body.String())
			}
			if native.captchaCalls != 1 || native.ordinaryCalls != 0 || native.calls != 1 || native.reads != 1 || native.rate.calls != 2 {
				t.Fatal("selected request retried, fell back or changed original rate admission")
			}
			last := native.last
			if native.token != token || last.Email != "Person@EXAMPLE.test" || last.CommandID != ack.CommandID || last.PreAuthID != "AgICAgICAgICAgICAgICAg" || last.Intent != magiclink.SignInOnly || last.Callback != c.CallbackURL || last.TenantID != "tenant-a" || last.Origin != string(c.Origin) || last.Device == "" || last.Network != "198.51.100.1" || last.Cookie.Token() == "" {
				t.Fatal("selected request changed original input or browser correlation")
			}
			if c.DeliveryLocale != nil && !slices.Equal(last.DeliveryLocales, []string{"fi", "en"}) {
				t.Fatal("selected CAPTCHA lost optional delivery locale ordering")
			}
			originalKey, err := identity.NewIdempotencyKey([]byte(r.Header.Get("Idempotency-Key")))
			if err != nil {
				t.Fatal(err)
			}
			wantKey, _ := originalKey.Digest([32]byte{7})
			gotKey, err := last.IdempotencyKey.Digest([32]byte{7})
			if err != nil || gotKey != wantKey {
				t.Fatal("selected CAPTCHA changed the original request key")
			}
			if len(native.borrowed) != len(token) || !bytes.Equal(native.borrowed, make([]byte, len(token))) {
				t.Fatal("selected request retained borrowed CAPTCHA bytes after pipeline exit")
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Location") != "" || len(response.Result().Cookies()) != 0 || response.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("CAPTCHA request acquired session or redirect response custody")
			}
			for _, forbidden := range []string{"captchaToken", "synthetic-magic-link-provider-response", "synthetic private failure", "Person@", "Original-Custody_001"} {
				if strings.Contains(response.Body.String(), forbidden) {
					t.Fatal("neutral acknowledgement disclosed private request input")
				}
			}
		})
	}
}

func TestRequestCaptchaClosedInputAndByteBounds(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		want        int
	}{
		{"missing", "", http.StatusBadRequest},
		{"null", `,"captchaToken":null`, http.StatusBadRequest},
		{"empty", `,"captchaToken":""`, http.StatusBadRequest},
		{"not a string", `,"captchaToken":true`, http.StatusBadRequest},
		{"duplicate", `,"captchaToken":"one","captchaToken":"two"`, http.StatusBadRequest},
		{"unknown field", `,"captchaToken":"one","recipient":"other"`, http.StatusBadRequest},
		{"one byte", `,"captchaToken":"a"`, http.StatusOK},
		{"8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, http.StatusOK},
		{"over byte bound", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, native := requestCaptchaFixture(t)
			handler, _ := requestCaptchaDocument(t, c, true)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request(requestCaptchaBody(tc.field)))
			if response.Code != tc.want || native.ordinaryCalls != 0 {
				t.Fatalf("selected bounded input: status=%d, want %d", response.Code, tc.want)
			}
			if tc.want == http.StatusOK {
				if native.captchaCalls != 1 || native.reads != 1 || native.rate.calls != 2 {
					t.Fatal("valid CAPTCHA input did not reach selected native admission")
				}
			} else if native.captchaCalls != 0 || native.reads != 0 || native.rate.calls != 0 {
				t.Fatal("invalid CAPTCHA input entered rate or native work")
			}
		})
	}
}

func TestRequestCaptchaKeepsExistingBrowserAdmission(t *testing.T) {
	for _, missing := range []string{"Origin", "Cookie", "Idempotency-Key"} {
		t.Run(missing, func(t *testing.T) {
			c, native := requestCaptchaFixture(t)
			handler, _ := requestCaptchaDocument(t, c, true)
			r := request(requestCaptchaBody(`,"captchaToken":"synthetic-request-captcha"`))
			r.Header.Del(missing)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			want := http.StatusBadRequest
			if missing == "Origin" {
				want = http.StatusForbidden
			}
			if response.Code != want || native.captchaCalls != 0 || native.ordinaryCalls != 0 || native.reads != 0 || native.rate.calls != 0 {
				t.Fatal("CAPTCHA selection bypassed existing browser admission")
			}
		})
	}
}

func TestRequestCaptchaRequiresTheSameConfiguredOwner(t *testing.T) {
	c, native := requestCaptchaFixture(t)
	c.Service = native.work
	nilConfig := c
	var nilOwner *requestCaptchaWork
	nilConfig.Service = nilOwner
	for _, config := range []magiclinkhttp.FeatureConfig{{}, {Request: &c}, {Request: &nilConfig}} {
		feature, err := magiclinkhttp.NewFeatureWithRequestCaptcha(config)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
			t.Fatal("CAPTCHA selection accepted a missing, nil or ordinary-only service")
		}
	}
}

func TestRequestCaptchaWireAndExplicitLegacySelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "CAPTCHA"}[selected], func(t *testing.T) {
			c, native := requestCaptchaFixture(t)
			handler, document := requestCaptchaDocument(t, c, selected)
			var doc struct {
				Paths map[string]map[string]struct {
					OperationID string `json:"operationId"`
					RequestBody struct {
						Content map[string]struct {
							Schema struct {
								AdditionalProperties *bool
								Required             []string
								Properties           map[string]struct {
									Type      string
									WriteOnly bool
									MinLength int
									MaxLength int
								}
							}
						}
					}
					Responses json.RawMessage
				}
			}
			if json.Unmarshal(document.JSON(), &doc) != nil {
				t.Fatal("selected document is not JSON")
			}
			op := doc.Paths["/v1/magic-link/request"]["post"]
			schema := op.RequestBody.Content["application/json"].Schema
			field, present := schema.Properties["captchaToken"]
			if len(doc.Paths) != 1 || op.OperationID != "identity.magic-link.request" || schema.AdditionalProperties == nil || *schema.AdditionalProperties || present != selected || slices.Contains(schema.Required, "captchaToken") != selected {
				t.Fatal("wire selection differs from the canonical request decoder")
			}
			if selected && (field.Type != "string" || !field.WriteOnly || field.MinLength != 1 || field.MaxLength != 8192) || bytes.Contains(op.Responses, []byte("captchaToken")) {
				t.Fatal("wire CAPTCHA bounds or write-only custody differ")
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request(requestCaptchaBody(`,"captchaToken":"synthetic-response"`)))
			if selected {
				if response.Code != http.StatusOK || native.captchaCalls != 1 || native.ordinaryCalls != 0 {
					t.Fatal("documented selected request did not reach the CAPTCHA owner")
				}
				return
			}
			if response.Code != http.StatusBadRequest || native.captchaCalls != 0 || native.ordinaryCalls != 0 || native.rate.calls != 0 {
				t.Fatal("ordinary profile accepted an unselected CAPTCHA field")
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request(body))
			if response.Code != http.StatusOK || native.ordinaryCalls != 1 || native.captchaCalls != 0 {
				t.Fatal("ordinary profile implicitly dispatched to CAPTCHA")
			}
		})
	}
}

// A localized CAPTCHA wire renders its rejection with the configured denial
// text, so selecting CAPTCHA needs no catalog change.
func TestRequestCaptchaRejectionIsLocalized(t *testing.T) {
	c, native := requestCaptchaFixture(t)
	localization := requestErrorLocalization(t)
	c.Localization = &localization
	native.outcome = identity.CommitOutcomeNotCommitted
	native.rejected = errors.New("synthetic provider rejection")
	native.failure = native.rejected
	handler, _ := requestCaptchaDocument(t, c, true)
	r := request(requestCaptchaBody(`,"captchaToken":"synthetic-token"`))
	r.Header.Set("Accept-Language", "fi")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, r)
	document := requestErrorDocument(t, response)
	var code, message string
	_ = json.Unmarshal(document["error"], &code)
	_ = json.Unmarshal(document["message"], &message)
	if response.Code != http.StatusForbidden || code != "captcha_rejected" || message != "Pyyntöä ei voitu käsitellä: denied" || response.Header().Get("Content-Language") != "fi" {
		t.Fatal("CAPTCHA rejection was not localized", response.Code, response.Body.String())
	}
	assertRequestErrorCustody(t, response)
}
