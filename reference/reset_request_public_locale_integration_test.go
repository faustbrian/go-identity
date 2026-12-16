//go:build integration

package reference_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
)

const referenceFinnishResetRequestConflict = "Salasanan palautuspyyntö on ristiriidassa aiemman pyynnön kanssa."

func TestReferenceServerNativePasswordResetPublicLocalization(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "machine-only"
		if selected {
			name = "localized-public-errors"
		}
		t.Run(name, func(t *testing.T) {
			witness := &referenceResetRequestPublicLocaleFixture{selected: selected}
			profile := referenceResetDeliveryProfile{
				name: name, language: "fi-FI,en;q=0.5",
				subject: "Vaihda salasanasi", bodyStart: "Vaihda salasana: ",
				postgresOnly:        true,
				requestPublicLocale: witness,
			}
			testNativeServerOriginalFlow(t, false, true, &profile)
			if witness.successes != 4 || len(witness.originals) != 2 || witness.conflicts != 3 {
				t.Fatal("reset public-localization witness missed native suppression, eligibility, replay or conflict", witness.successes, len(witness.originals), witness.conflicts)
			}
		})
	}
}

type referenceResetRequestPublicLocaleFixture struct {
	selected             bool
	t                    *testing.T
	next                 http.RoundTripper
	successes, conflicts int
	originals            map[string][]byte
}

func (s *referenceResetRequestPublicLocaleFixture) configuration(t *testing.T) *passwordhttp.ResetRequestLocalizationConfig {
	t.Helper()
	if !s.selected {
		return nil
	}
	var english []i18n.Message
	for _, message := range []struct{ code, text string }{
		{"invalid_request", "Invalid request."},
		{"origin_denied", "Request origin denied."},
		{"https_required", "A secure connection is required."},
		{"not_found", "Not found."},
		{"method_not_allowed", "Method not allowed."},
		{"misdirected_request", "Misdirected request."},
		{"rate_limited", "Too many requests."},
		{"rate_limiter_unavailable", "Password reset is temporarily unavailable."},
		{"denied", "Password reset denied."},
		{"unavailable", "Password reset is temporarily unavailable."},
		{"conflict", "Password reset conflicts with an existing request."},
		{"in_progress", "Password reset is already in progress."},
	} {
		english = append(english, i18n.Message{ID: i18n.MessageID("identity.password.reset-request." + message.code), Template: message.text})
	}
	en, err := i18n.NewCatalog("en", english)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := i18n.NewCatalog("fi", []i18n.Message{{ID: "identity.password.reset-request.conflict", Template: referenceFinnishResetRequestConflict}})
	if err != nil {
		t.Fatal(err)
	}
	return &passwordhttp.ResetRequestLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{en, fi}}
}

func (s *referenceResetRequestPublicLocaleFixture) wrap(t *testing.T, client *http.Client) *http.Client {
	t.Helper()
	s.t, s.next = t, client.Transport
	s.originals = make(map[string][]byte)
	wrapped := *client
	wrapped.Transport = s
	return &wrapped
}

func (s *referenceResetRequestPublicLocaleFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != "/v1/password/reset-request" {
		return s.next.RoundTrip(r)
	}
	response, err := s.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	payload := s.readResponse(response)
	response.Body = io.NopCloser(bytes.NewReader(payload))
	out := s.machineEnvelope(response, payload)
	if response.StatusCode != http.StatusOK || out.Accepted != true || out.CommitOutcome != "committed" || out.CommandID == "" || out.Recovery == nil || out.Error != "" {
		s.t.Fatal("public-localization profile changed native reset acceptance", response.StatusCode)
	}
	if response.Header.Get("Content-Language") != "" || referenceResetRequestPublicVariesByLanguage(response) {
		s.t.Fatal("successful reset acknowledgement acquired public-error localization metadata")
	}
	s.successes++
	key := string(out.Recovery.AttemptID)
	if original, exists := s.originals[key]; exists {
		if !bytes.Equal(original, payload) {
			s.t.Fatal("reset public localization changed committed replay bytes")
		}
	} else {
		s.originals[key] = bytes.Clone(payload)
	}
	if s.successes == 1 {
		s.proveChangedInputConflict(r)
	}
	return response, nil
}

func (s *referenceResetRequestPublicLocaleFixture) proveChangedInputConflict(original *http.Request) {
	s.t.Helper()
	if original.GetBody == nil {
		s.t.Fatal("native reset request has no replayable fixture body")
	}
	reader, err := original.GetBody()
	if err != nil {
		s.t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(reader, 16385))
	closed := reader.Close()
	if err != nil || closed != nil || len(data) > 16384 {
		s.t.Fatal("native reset request body cleanup or bound")
	}
	var changed map[string]string
	if json.Unmarshal(data, &changed) != nil {
		s.t.Fatal("native reset request body is not its original JSON contract")
	}
	// This is an ordinary keyed-input conflict, not a substitute native failure.
	// Retain the original command, callback, key, browser device and exact Origin.
	changed["identifier"] = "changed-recipient@example.invalid"
	data, err = json.Marshal(changed)
	if err != nil {
		s.t.Fatal(err)
	}
	defer clear(data)
	for _, preference := range []struct{ language, locale string }{
		{"", "en"},
		{"fi-FI,en;q=0.5", "fi"},
		{"sv-SE", "en"},
	} {
		request := original.Clone(original.Context())
		request.Body = io.NopCloser(bytes.NewReader(data))
		request.ContentLength = int64(len(data))
		request.GetBody = nil
		request.Header.Del("Accept-Language")
		if preference.language != "" {
			request.Header.Set("Accept-Language", preference.language)
		}
		response, err := s.next.RoundTrip(request)
		if err != nil {
			s.t.Fatal("native keyed reset conflict request", err)
		}
		payload := s.readResponse(response)
		out := s.machineEnvelope(response, payload)
		if response.StatusCode != http.StatusConflict || out.Accepted || out.Error != "conflict" || out.CommitOutcome != "unknown" || out.CommandID != "" || out.Recovery != nil || response.Header.Get("Retry-After") != "" {
			s.t.Fatal("localized reset conflict changed original machine classification or invented command custody", response.StatusCode)
		}
		var public map[string]any
		if json.Unmarshal(payload, &public) != nil {
			s.t.Fatal("native reset conflict is not JSON")
		}
		message, language := "Password reset conflicts with an existing request.", preference.locale
		if language == "fi" {
			message = referenceFinnishResetRequestConflict
		}
		if s.selected {
			if public["message"] != message || response.Header.Get("Content-Language") != language || !referenceResetRequestPublicVariesByLanguage(response) {
				s.t.Fatal("native reset conflict omitted configured public translation", preference.locale)
			}
		} else if public["message"] != nil || response.Header.Get("Content-Language") != "" || referenceResetRequestPublicVariesByLanguage(response) {
			s.t.Fatal("delivery-only locale profile selected public reset error localization")
		}
		s.conflicts++
	}
}

func (s *referenceResetRequestPublicLocaleFixture) readResponse(response *http.Response) []byte {
	s.t.Helper()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	closed := response.Body.Close()
	if err != nil || closed != nil || len(payload) > 16384 {
		s.t.Fatal("native reset response cleanup or bound")
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") != "" {
		s.t.Fatal("public reset localization changed no-store or credential custody")
	}
	for _, private := range []string{"recipient@example.invalid", "changed-recipient@example.invalid", "Original-Custody", "captchaToken", "sessionToken", "newPassword", "idempotencyKey"} {
		if bytes.Contains(payload, []byte(private)) {
			s.t.Fatal("public reset response disclosed private request or credential data")
		}
	}
	return payload
}

func (s *referenceResetRequestPublicLocaleFixture) machineEnvelope(response *http.Response, payload []byte) passwordhttp.ResetRequestResponse {
	s.t.Helper()
	var machine passwordhttp.ResetRequestResponse
	var public, original map[string]any
	if json.Unmarshal(payload, &machine) != nil || json.Unmarshal(payload, &public) != nil {
		s.t.Fatal("native reset response is not its original JSON contract")
	}
	if response.StatusCode != http.StatusOK {
		delete(public, "message")
	}
	data, err := json.Marshal(machine)
	if err != nil || json.Unmarshal(data, &original) != nil || !reflect.DeepEqual(original, public) {
		s.t.Fatal("public reset localization changed original closed machine or recovery fields")
	}
	return machine
}

func referenceResetRequestPublicVariesByLanguage(response *http.Response) bool {
	for _, value := range response.Header.Values("Vary") {
		for _, field := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(field), "Accept-Language") {
				return true
			}
		}
	}
	return false
}
