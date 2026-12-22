//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresLocalizedPasswordChange(t *testing.T) {
	witness := &referencePasswordChangeLocalizationFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, localePreferences: true, passwordChangeLocalization: witness,
	}, true)
	if !witness.completed {
		t.Fatal("selected password-change localization journey did not run")
	}
}

func referencePasswordChangeLocalization(t *testing.T) *passwordhttp.ChangeLocalizationConfig {
	t.Helper()
	var english []i18n.Message
	for _, message := range []struct{ code, text string }{
		{"invalid_request", "Invalid request."},
		{"origin_or_csrf_denied", "Request origin or confirmation denied."},
		{"not_found", "Not found."},
		{"method_not_allowed", "Method not allowed."},
		{"misdirected_request", "Misdirected request."},
		{"rate_limited", "Too many requests."},
		{"denied", "Password change denied."},
		{"unavailable", "Password change is temporarily unavailable."},
		{"conflict", "Password change conflicts with an existing request."},
		{"in_progress", "Password change is already in progress."},
	} {
		english = append(english, i18n.Message{ID: i18n.MessageID("identity.password.change." + message.code), Template: message.text})
	}
	en, err := i18n.NewCatalog("en", english)
	if err != nil {
		t.Fatal(err)
	}
	var finnish []i18n.Message
	for code, text := range referenceFinnishPasswordChangeErrors {
		finnish = append(finnish, i18n.Message{ID: i18n.MessageID("identity.password.change." + code), Template: text})
	}
	fi, err := i18n.NewCatalog("fi", finnish)
	if err != nil {
		t.Fatal(err)
	}
	return &passwordhttp.ChangeLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{en, fi}}
}

var referenceFinnishPasswordChangeErrors = map[string]string{
	"origin_or_csrf_denied": "Pyynnön alkuperä tai vahvistus hylättiin.",
	"denied":                "Salasanan vaihtaminen evättiin.",
	"unavailable":           "Salasanan vaihtaminen ei ole juuri nyt käytettävissä.",
}

type referencePasswordChangeLocalizationFixture struct{ completed bool }

func (s *referencePasswordChangeLocalizationFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, user identity.UserID, screens *atomic.Int32,
) {
	t.Helper()
	var originalSession []*http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == "__Host-session" {
			originalSession = append(originalSession, cookie)
		}
	}
	// This reuses the migrated durable preference owner with the genuine original
	// session. Password-change text still follows its separate header-only contract.
	proveReferenceLocalePreferences(t, ctx, features, user, originalSession, csrf)
	for _, language := range []string{"", "fi-FI,en;q=0.5"} {
		missingProof, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(map[string]string{
			"proofID": string(missingProof), "newPassword": "synthetic-changed-password", "sessionDisposition": "revoke-all",
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/password/change", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		key := "localized-change-missing-proof-default"
		if language != "" {
			r.Header.Set("Accept-Language", language)
			key = "localized-change-missing-proof-finnish"
		}
		r.Header.Set("Idempotency-Key", key)
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("genuine password-change proof-failure request", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		clear(data)
		if err != nil || closed != nil || len(payload) > 16384 {
			t.Fatal("password-change proof-failure response cleanup or bound")
		}
		var out map[string]any
		if err := json.Unmarshal(payload, &out); err != nil {
			t.Fatal(err)
		}
		locale, message := "en", "Password change denied."
		if language != "" {
			locale, message = "fi", referenceFinnishPasswordChangeErrors["denied"]
		}
		if response.StatusCode != http.StatusForbidden || out["error"] != "denied" || out["commitOutcome"] != "none" || out["changed"] != false ||
			out["message"] != message || response.Header.Get("Content-Language") != locale || screens.Load() != 0 {
			t.Fatal("localized proof failure changed original denial or used saved locale as authority", response.StatusCode, out)
		}
		if out["commandID"] != nil || out["recovery"] != nil || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("localized missing proof manufactured command or credential output")
		}
	}

	// Observe the unchanged full public password-change journey over its actual
	// TLS transport, not a substitute proof, password or session implementation.
	observer := &referencePasswordChangeLocalizationTransport{t: t, next: client.Transport}
	localizedClient := *client
	localizedClient.Transport = observer
	proveReferencePasswordProtection(t, ctx, f, features, &localizedClient, base, origin, cookies, csrf, screens)
	if observer.successes != 1 || observer.denials < 3 {
		t.Fatal("localized witness did not observe native commit, rollback and revoked-session denial", observer.successes, observer.denials)
	}
	s.completed = true
}

type referencePasswordChangeLocalizationTransport struct {
	t                  *testing.T
	next               http.RoundTripper
	successes, denials int
}

func (s *referencePasswordChangeLocalizationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != "/v1/password/change" {
		return s.next.RoundTrip(r)
	}
	request := r.Clone(r.Context())
	request.Header.Set("Accept-Language", "fi-FI,en;q=0.5")
	response, err := s.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	closed := response.Body.Close()
	if err != nil || closed != nil || len(payload) > 16384 {
		s.t.Fatal("localized native change response cleanup or bound")
	}
	response.Body = io.NopCloser(bytes.NewReader(payload))
	var out map[string]any
	var machine passwordhttp.ChangeResponse
	if json.Unmarshal(payload, &out) != nil || json.Unmarshal(payload, &machine) != nil {
		s.t.Fatal("localized native change response is not its original JSON contract")
	}
	var variesByLanguage bool
	for _, value := range response.Header.Values("Vary") {
		for _, field := range strings.Split(value, ",") {
			variesByLanguage = variesByLanguage || strings.EqualFold(strings.TrimSpace(field), "Accept-Language")
		}
	}
	if response.StatusCode == http.StatusOK {
		s.successes++
		if out["message"] != nil || response.Header.Get("Content-Language") != "" || variesByLanguage {
			s.t.Fatal("successful native change acquired localized error text or headers")
		}
	} else {
		s.denials++
		message, known := referenceFinnishPasswordChangeErrors[machine.Error]
		if !known || out["message"] != message || response.Header.Get("Content-Language") != "fi" || !variesByLanguage {
			s.t.Fatal("native password-change denial lost selected public translation", response.StatusCode, machine.Error)
		}
		delete(out, "message")
	}
	wire, err := json.Marshal(machine)
	if err != nil {
		s.t.Fatal(err)
	}
	var original map[string]any
	if json.Unmarshal(wire, &original) != nil || !reflect.DeepEqual(original, out) {
		s.t.Fatal("localized change altered original machine fields or closed recovery metadata")
	}
	return response, nil
}
