package phonehttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	phonehttp "github.com/faustbrian/go-identity/http/phone"
)

func TestPasswordResetDeliveryLocaleDocumentation(t *testing.T) {
	for _, selected := range []bool{false, true} {
		config, _, _ := resetTransportFixture(t)
		if selected {
			config.DeliveryLocales = &phonehttp.PasswordResetDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
		}
		feature, err := phonehttp.NewPasswordResetFeature(config)
		if err != nil {
			t.Fatal(err)
		}
		_, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Paths map[string]map[string]struct {
				Parameters []struct{ Name, In string }
			}
		}
		if err := json.Unmarshal(doc.JSON(), &wire); err != nil {
			t.Fatal(err)
		}
		for _, suffix := range []string{"request", "complete"} {
			const prefix = "/v1/phone/password-reset-"
			operation, ok := wire.Paths[prefix+suffix]["post"]
			if !ok {
				t.Fatal("phone reset operation missing", suffix)
			}
			language := 0
			for _, p := range operation.Parameters {
				if p.Name == "Accept-Language" && p.In == "header" {
					language++
				}
			}
			if language > 1 || (language == 1) != (selected && suffix == "request") {
				t.Fatal("language negotiation advertised outside its selected initiation operation", selected, suffix)
			}
		}
	}
}

func TestPasswordResetRequestDeliveryLocaleHTTPSelection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		enabled   bool
		want      []string
		status    int
	}{
		{"unselected ignores header", []string{"fi-FI"}, false, nil, http.StatusAccepted},
		{"weighted Finnish preference", []string{"en;q=0.4, fi-FI;q=0.8"}, true, []string{"fi", "en"}, http.StatusAccepted},
		{"missing uses configured order", nil, true, []string{"en", "fi"}, http.StatusAccepted},
		{"unsupported uses configured order", []string{"sv-SE"}, true, []string{"en", "fi"}, http.StatusAccepted},
		{"malformed uses configured order", []string{"fi;q=invalid"}, true, []string{"en", "fi"}, http.StatusAccepted},
		{"multiple headers use configured order", []string{"fi", "en"}, true, []string{"en", "fi"}, http.StatusAccepted},
		{"oversized uses configured order", []string{strings.Repeat("f", 4097)}, true, []string{"en", "fi"}, http.StatusAccepted},
		{"excluded fallback stays excluded", []string{"fi, en;q=0"}, true, []string{"fi"}, http.StatusAccepted},
		{"all excluded rejects before native work", []string{"*;q=0"}, true, nil, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, owner, request := resetTransportFixture(t)
			if tc.enabled {
				config.DeliveryLocales = &phonehttp.PasswordResetDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			}
			for _, language := range tc.languages {
				request.Header.Add("Accept-Language", language)
			}
			handler, err := phonehttp.NewPasswordResetRequestHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("status %d, want %d", response.Code, tc.status)
			}
			if tc.status != http.StatusAccepted {
				if len(owner.events) != 0 {
					t.Fatal("unacceptable locale reached risk or native request")
				}
				return
			}
			if !slices.Equal(owner.events, []string{"request-risk", "request"}) {
				t.Fatal("delivery selection changed the owned initiation path")
			}
			if !slices.Equal(owner.request.DeliveryLocales, tc.want) || tc.want == nil && owner.request.DeliveryLocales != nil {
				t.Fatal("native request did not receive the selected canonical locale chain")
			}
			assertPasswordResetLocaleAcknowledgment(t, response)
		})
	}
}

func TestPasswordResetRequestDeliveryLocalePreservesPrivateAcknowledgment(t *testing.T) {
	for _, mode := range []string{"queued", "ineligible", "risk-unavailable", "native-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			config, owner, request := resetTransportFixture(t)
			config.DeliveryLocales = &phonehttp.PasswordResetDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			request.Header.Set("Accept-Language", "fi-FI")
			switch mode {
			case "ineligible":
				owner.riskErr = identity.ForbiddenError{}
			case "risk-unavailable":
				owner.riskErr = identity.UnavailableError{}
			case "native-unavailable":
				owner.nativeErr = identity.UnavailableError{}
			}
			handler, err := phonehttp.NewPasswordResetRequestHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			assertPasswordResetLocaleAcknowledgment(t, response)
			if owner.riskErr != nil {
				if !slices.Equal(owner.events, []string{"request-risk"}) {
					t.Fatal("locale selection bypassed initiation risk denial")
				}
			} else if !slices.Equal(owner.request.DeliveryLocales, []string{"fi", "en"}) {
				t.Fatal("selected locales did not reach the native request")
			}
		})
	}
}

func TestPasswordResetRequestDeliveryLocaleRejectsBodySelection(t *testing.T) {
	for _, field := range []string{`"locale":"fi"`, `"deliveryLocales":["fi"]`} {
		t.Run(field, func(t *testing.T) {
			config, owner, request := resetTransportFixture(t)
			config.DeliveryLocales = &phonehttp.PasswordResetDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			request.Header.Set("Accept-Language", "en")
			request = replaceResetBody(request, `{"commandID":"AgICAgICAgICAgICAgICAg","riskIssuanceCommandID":"AwMDAwMDAwMDAwMDAwMDAw","flowID":"BAQEBAQEBAQEBAQEBAQEBA","number":"+12025550123",`+field+`}`)
			handler, err := phonehttp.NewPasswordResetRequestHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || len(owner.events) != 0 {
				t.Fatal("body locale selection reached risk or native work", response.Code)
			}
		})
	}
}

func TestPasswordResetDeliveryLocaleDoesNotAffectCompletion(t *testing.T) {
	for _, language := range []string{"fi-FI", "*;q=0"} {
		t.Run(language, func(t *testing.T) {
			config, owner, request := resetTransportFixture(t)
			config.DeliveryLocales = &phonehttp.PasswordResetDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			request = resetCompleteTransportRequest(t, request, config.Now())
			request.Header.Set("Accept-Language", language)
			handler, err := phonehttp.NewPasswordResetCompleteHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !slices.Equal(owner.events, []string{"source", "complete-risk", "complete"}) {
				t.Fatal("delivery language changed the native completion path", response.Code)
			}
			var out phonehttp.PasswordResetResponse
			if json.Unmarshal(response.Body.Bytes(), &out) != nil || !out.Completed || !out.SessionsRevoked || out.CredentialVersion != 2 || out.CommitOutcome != "committed" {
				t.Fatal("delivery language changed the completion response")
			}
			if response.Header().Get("Content-Language") != "" || response.Header().Get("Set-Cookie") != "" {
				t.Fatal("delivery language localized completion or issued a session")
			}
		})
	}
}

func assertPasswordResetLocaleAcknowledgment(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code != http.StatusAccepted || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
		t.Fatal("delivery selection changed the private request acknowledgment", response.Code)
	}
	if response.Header().Get("Content-Language") != "" || strings.Contains(strings.ToLower(response.Header().Get("Vary")), "accept-language") {
		t.Fatal("delivery selection localized the public acknowledgment")
	}
	var out map[string]any
	if json.Unmarshal(response.Body.Bytes(), &out) != nil || len(out) != 2 || out["accepted"] != true || out["commandID"] != "AgICAgICAgICAgICAgICAg" {
		t.Fatal("delivery selection exposed private outcome or recovery authority")
	}
}
