package magiclinkhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
)

func TestRequestSelectsDeliveryLocaleWithoutChangingAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		header  string
		want    []string
	}{
		{"weighted regional match", true, "en;q=0.4, fi-FI;q=0.9", []string{"fi", "en"}},
		{"unsupported language uses default", true, "de", []string{"en", "fi"}},
		{"malformed hint uses default", true, "fi;q=invalid", []string{"en", "fi"}},
		{"exact language bound is accepted", true, "fi" + strings.Repeat(" ", 4094), []string{"fi", "en"}},
		{"over-limit hint uses default", true, "fi" + strings.Repeat(" ", 4095), []string{"en", "fi"}},
		{"excluded fallback stays excluded", true, "fi, en;q=0", []string{"fi"}},
		{"unselected ignores header", false, "fi", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service := fixture(t)
			if tc.enabled {
				c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			}
			h, err := magiclinkhttp.NewRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := request(body)
			r.Header.Set("Accept-Language", tc.header)
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			if out.Code != http.StatusOK || !slices.Equal(service.last.DeliveryLocales, tc.want) {
				t.Fatalf("status=%d locales=%v, want 200 and %v", out.Code, service.last.DeliveryLocales, tc.want)
			}
			var ack map[string]json.RawMessage
			if json.Unmarshal(out.Body.Bytes(), &ack) != nil || len(ack) != 3 || string(ack["accepted"]) != "true" || string(ack["commitOutcome"]) != `"committed"` || ack["commandID"] == nil || out.Header().Get("Content-Language") != "" {
				t.Fatal("locale selection changed neutral acknowledgement")
			}
		})
	}
}

func TestRequestDeliveryLocaleConflictIsNeutral(t *testing.T) {
	c, service := fixture(t)
	c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
	service.outcome, service.failure = 0, identity.ConflictError{}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	r.Header.Set("Accept-Language", "fi")
	out := httptest.NewRecorder()
	h.ServeHTTP(out, r)
	var ack magiclinkhttp.RequestResponse
	if out.Code != http.StatusConflict || json.Unmarshal(out.Body.Bytes(), &ack) != nil || ack.Accepted || ack.CommitOutcome != "conflict" || ack.Error != "conflict" {
		t.Fatalf("changed keyed intent: status=%d, outcome=%q, code=%q", out.Code, ack.CommitOutcome, ack.Error)
	}
}
