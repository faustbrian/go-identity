//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestReferencePostgresLocalePreferenceHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailChangeCase: "queries-get-http", localePreferences: true,
		localeEmailDenial: true, localePreferencesHTTP: true,
	})
}

func proveReferenceHTTPSLocalePreferences(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	const path = "/v1/i18n/preference"
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	do := func(method, endpoint, body, requestOrigin, proof string, id identity.CommandID, authenticated bool, status int) (*http.Response, map[string]string) {
		t.Helper()
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		r, err := http.NewRequestWithContext(ctx, method, base+endpoint, payload)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPut {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", requestOrigin)
			r.Header.Set("X-CSRF-Token", proof)
			r.Header.Set("Idempotency-Key", string(id))
		}
		if authenticated {
			for _, cookie := range cookies {
				r.AddCookie(cookie)
			}
		}
		r.Header.Set("Accept-Language", "en")
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status || len(res.Cookies()) != 0 || !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
			t.Fatalf("%s %s: want status %d and no-store/no-cookie response; got %d", method, endpoint, status, res.StatusCode)
		}
		var wire map[string]string
		if strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
			if err := json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&wire); err != nil {
				t.Fatal(err)
			}
		}
		return res, wire
	}
	assertPreference := func(wire map[string]string, locale, version string) {
		t.Helper()
		if len(wire) != 3 || wire["locale"] != locale || wire["version"] != version || wire["noticeVersion"] != "7" {
			t.Fatal("durable projection differs from stored preference")
		}
	}
	const finnish = `{"locale":"fi","expectedVersion":"0","noticeVersion":"7"}`
	const english = `{"locale":"en","expectedVersion":"1","noticeVersion":"7"}`
	const emailPath = "/v1/email/address-get?addressID=missing-address"
	_, absent := do(http.MethodGet, path, "", "", "", "", true, http.StatusNotFound)
	if absent["error"] != "preference_absent" {
		t.Fatal("default language was represented as a persisted preference")
	}
	res, localized := do(http.MethodGet, emailPath, "", "", "", "", true, http.StatusForbidden)
	if res.Header.Get("Content-Language") != "en" || localized["message"] != localizedEmailGetEn {
		t.Fatal("absence did not use configured fallback")
	}
	do(http.MethodGet, path, "", "", "", "", false, http.StatusForbidden)
	original := newID()
	do(http.MethodPut, path, finnish, "https://unselected.example", csrf, original, true, http.StatusForbidden)
	do(http.MethodPut, path, finnish, origin, "", original, true, http.StatusForbidden)
	if csrf == "" {
		t.Fatal("signin did not return the original session synchronizer")
	}
	otherFirst := "A"
	if csrf[0] == 'A' {
		otherFirst = "B"
	}
	do(http.MethodPut, path, finnish, origin, otherFirst+csrf[1:], original, true, http.StatusForbidden)
	_, saved := do(http.MethodPut, path, finnish, origin, csrf, original, true, http.StatusOK)
	assertPreference(saved, "fi", "1")
	_, read := do(http.MethodGet, path, "", "", "", "", true, http.StatusOK)
	assertPreference(read, "fi", "1")
	res, localized = do(http.MethodGet, emailPath, "", "", "", "", true, http.StatusForbidden)
	if res.Header.Get("Content-Language") != "fi" || localized["error"] != "denied" || localized["message"] != localizedEmailGetFi {
		t.Fatal("localized denial did not use the saved preference or changed its machine code")
	}
	_, changed := do(http.MethodPut, path, english, origin, csrf, newID(), true, http.StatusOK)
	assertPreference(changed, "en", "2")
	_, replayed := do(http.MethodPut, path, finnish, origin, csrf, original, true, http.StatusOK)
	assertPreference(replayed, "fi", "1")
	do(http.MethodPut, path, english, origin, csrf, original, true, http.StatusConflict)
	do(http.MethodPut, path, finnish, origin, csrf, newID(), true, http.StatusConflict)
	_, current := do(http.MethodGet, path, "", "", "", "", true, http.StatusOK)
	assertPreference(current, "en", "2")
}
