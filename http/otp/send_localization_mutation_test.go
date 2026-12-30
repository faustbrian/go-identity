package otphttp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

// localizedSendFailure answers one unknown send failure through error
// localization and returns the status, headers and body.
func localizedSendFailure(t *testing.T, message, language string) (int, http.Header, string) {
	t.Helper()
	c, owner, r := sendFixture(t)
	owner.result.Outcome = identity.CommitOutcomeUnknown
	owner.err = errors.New("private diagnostic")
	config := sendLocalization(t)
	if message != "" {
		for i := range config.Catalogs[0].Messages {
			config.Catalogs[0].Messages[i].Template = message
		}
	}
	h, err := otphttp.NewEmailSigninSendHandlerWithLocalization(c, config)
	if err != nil {
		t.Fatal(err)
	}
	if language != "" {
		r.Header.Set("Accept-Language", language)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Header(), w.Body.String()
}

func TestSendLocalizationReadsTheLongestAcceptLanguage(t *testing.T) {
	for _, row := range []struct {
		header, locale string
	}{
		{"fi" + strings.Repeat(" ", 4094), "fi"},
		{"fi" + strings.Repeat(" ", 4095), "en"},
	} {
		status, header, body := localizedSendFailure(t, "", row.header)
		var out map[string]any
		if status != http.StatusServiceUnavailable || json.Unmarshal([]byte(body), &out) != nil || header.Get("Content-Language") != row.locale || out["message"] != row.locale+": unavailable" {
			t.Fatal("the error language bound was applied wrongly", len(row.header), header.Get("Content-Language"), out["message"])
		}
	}
}

func TestSendLocalizationAdmitsTheLongestResponse(t *testing.T) {
	_, _, small := localizedSendFailure(t, "a", "")
	// Each '<' is six JSON bytes and each 'a' one; the body includes its
	// trailing newline, so a body of exactly 16384 bytes is the bound.
	for _, size := range []int{16384, 16385} {
		escaped := size - (len(small) - 1)
		message := strings.Repeat("<", escaped/6) + strings.Repeat("a", escaped%6)
		status, header, body := localizedSendFailure(t, message, "")
		var out map[string]any
		if status != http.StatusServiceUnavailable || json.Unmarshal([]byte(body), &out) != nil || out["error"] != "unavailable" {
			t.Fatal("a bounded localized failure changed its status", size, status)
		}
		if size == 16384 && (len(body) != size || out["message"] != message || header.Get("Content-Language") != "en") {
			t.Fatal("the longest localized response was refused", size, len(body), header.Get("Content-Language"))
		}
		if size == 16385 && (out["message"] != nil || header.Get("Content-Language") != "" || len(body) >= size) {
			t.Fatal("an oversized localized response was written", size, len(body))
		}
	}
}
