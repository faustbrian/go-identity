package passwordhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
)

func TestResetRequestDeliveryLocaleHTTPSelection(t *testing.T) {
	for _, tc := range []struct {
		name, language string
		enabled        bool
		want           []string
		status         int
	}{
		{"unselected ignores header", "fi", false, nil, http.StatusOK},
		{"weighted regional match", "en;q=0.4, fi-FI;q=0.8", true, []string{"fi", "en"}, http.StatusOK},
		{"unsupported uses configured order", "sv-SE", true, []string{"en", "fi"}, http.StatusOK},
		{"explicitly excluded fallback", "fi, en;q=0", true, []string{"fi"}, http.StatusOK},
		{"all excluded before admission", "*;q=0", true, nil, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, signup, _, device := newSignup(t)
			work := &resetRequestWork{base: f}
			config := passwordhttp.ResetRequestConfig{Network: signup.Network, Service: work, Rate: signup.Rate, Origin: signup.Origin, CallbackURL: "https://identity.test/reset", Device: signup.Device, ActorID: signup.ActorID, PolicyRevision: signup.PolicyRevision, Now: signup.Now, MaximumDuration: signup.MaximumDuration}
			if tc.enabled {
				config.DeliveryLocales = &passwordhttp.ResetDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			}
			feature, err := passwordhttp.NewFeature(passwordhttp.FeatureConfig{ResetRequest: &config})
			if err != nil {
				t.Fatal(err)
			}
			handler, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Reset", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			var openAPI struct {
				Paths map[string]map[string]struct {
					Parameters []struct {
						Name     string `json:"name"`
						Required bool   `json:"required"`
					} `json:"parameters"`
				} `json:"paths"`
			}
			if err := json.Unmarshal(document.JSON(), &openAPI); err != nil {
				t.Fatal(err)
			}
			total := 0
			for _, parameter := range openAPI.Paths["/v1/password/reset-request"]["post"].Parameters {
				if parameter.Name == "Accept-Language" {
					total++
					if parameter.Required {
						t.Fatal("delivery language cannot be required")
					}
				}
			}
			if total > 1 || (total == 1) != tc.enabled {
				t.Fatal("delivery language must be advertised only when selected")
			}
			request := signupRequest(f, device)
			request.URL.Path, request.RequestURI = "/v1/password/reset-request", "/v1/password/reset-request"
			request.Header.Set("Accept-Language", tc.language)
			request.Body = signupBody(request, `{"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","identifier":"person@EXAMPLE.test","callbackURL":"https://identity.test/reset"}`)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("status %d, want %d", response.Code, tc.status)
			}
			if tc.status != http.StatusOK {
				if f.rate.calls != 0 || work.reads != 0 || work.calls != 0 {
					t.Fatal("unacceptable locale entered rate or native admission")
				}
				return
			}
			if work.calls != 1 || !slices.Equal(work.last.DeliveryLocales, tc.want) {
				t.Fatal("selected delivery locales did not reach the native workflow")
			}
			if response.Header().Get("Content-Language") != "" {
				t.Fatal("delivery language must not change the public acknowledgement")
			}
		})
	}
}
