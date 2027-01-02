package otphttp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

// localizedUnavailable serves the fixture's 503 through the localized
// feature with the default catalog's unavailable message set to message.
func localizedUnavailable(t *testing.T, message, language string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	c, _, body := fixture(t)
	config := signinLocalization(t)
	for i := range config.Catalogs[0].Messages {
		if config.Catalogs[0].Messages[i].ID == "identity.otp.signin.unavailable" {
			config.Catalogs[0].Messages[i].Template = message
		}
	}
	feature, err := otphttp.NewSigninFeatureWithLocalization(c, config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	if language != "" {
		r.Header.Set("Accept-Language", language)
	}
	w := httptest.NewRecorder()
	feature.Operations()[0].Handler.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusServiceUnavailable || out["error"] != "unavailable" {
		t.Fatal("localization changed the original failure", w.Code, out)
	}
	return w, out
}

func TestSigninLocalizationReadsTheLongestLanguageHeader(t *testing.T) {
	language := "fi" + strings.Repeat(" ", 4094)
	w, out := localizedUnavailable(t, "en: unavailable", language)
	if len(language) != 4096 || w.Header().Get("Content-Language") != "fi" || out["message"] != "fi: unavailable" {
		t.Fatal("the longest admissible Accept-Language was ignored", w.Header().Get("Content-Language"), out["message"])
	}
}

func TestSigninLocalizationBoundsTheFinalResponseExactly(t *testing.T) {
	const probe = 1000
	w, _ := localizedUnavailable(t, strings.Repeat("a", probe), "")
	fixed := w.Body.Len() - probe // the body is the JSON plus its newline
	for _, row := range []struct {
		body      int
		localized bool
	}{
		{16384, true},  // len(data)+1 is the bound itself
		{16385, false}, // one byte over
		{16386, false},
	} {
		// Each '<' escapes to six JSON bytes, which keeps the template within
		// the catalog's own bound while the response reaches 16 KiB.
		size := row.body - fixed
		escaped := (size - 10) / 6
		w, out := localizedUnavailable(t, strings.Repeat("<", escaped)+strings.Repeat("a", size-6*escaped), "")
		_, present := out["message"]
		if present != row.localized || (w.Header().Get("Content-Language") == "en") != row.localized || w.Body.Len() > 16384 {
			t.Fatal("the localized response bound was not exact", row.body, present, w.Body.Len())
		}
	}
}

// The localized writer falls back when a message renders empty, and no
// catalog that would render one is admitted: empty templates, comment-only
// templates and empty string actions are all refused at construction.
func TestSigninLocalizationRefusesTemplatesThatRenderEmpty(t *testing.T) {
	for _, template := range []string{"", "{{/*c*/}}", " {{- /*c*/ -}} ", "{{\"\"}}", "  {{- /*c*/}}"} {
		c, _, _ := fixture(t)
		config := signinLocalization(t)
		for i := range config.Catalogs[0].Messages {
			config.Catalogs[0].Messages[i].Template = template
		}
		if _, err := otphttp.NewSigninFeatureWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("a template rendering an empty message was admitted", template, err)
		}
	}
}
