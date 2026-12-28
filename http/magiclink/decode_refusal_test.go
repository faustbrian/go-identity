package magiclinkhttp_test

import (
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
	"github.com/faustbrian/go-identity/email"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

func withField(t *testing.T, raw, name string, value any) string {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil || fields == nil {
		t.Fatal("not a JSON object", err)
	}
	fields[name] = value
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("undecodable error body", w.Body.String())
	}
	return out.Error
}

// unavailableRateSource fails the recipient normalization read.
type unavailableRateSource struct{ *work }

func (unavailableRateSource) RequestRateSource(context.Context, email.AddressInput) (string, error) {
	return "", errors.New("private normalization outage")
}

// Malformed request input is refused before native work, with its typed code.
func TestRequestDecodeRefusesMalformedInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		source bool
		status int
		code   string
	}{
		{"null email", withField(t, body, "email", nil), false, http.StatusBadRequest, "invalid_request"},
		{"malformed flow", withField(t, body, "preAuthID", "not-a-flow"), false, http.StatusBadRequest, "invalid_request"},
		{"unknown intent", withField(t, body, "intent", "signin-maybe"), false, http.StatusBadRequest, "invalid_request"},
		{"source outage", body, true, http.StatusServiceUnavailable, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service := fixture(t)
			if tc.source {
				c.Service = unavailableRateSource{service}
			}
			h, err := magiclinkhttp.NewRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := request(tc.body)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || errorCode(t, w) != tc.code || service.calls != 0 || strings.Contains(w.Body.String(), "private") {
				t.Fatal("malformed request input reached native work or lost its code", w.Code, w.Body.String(), service.calls)
			}
		})
	}
}

// A malformed template language, including duplicate equivalent ranges, is
// treated as absent: the request proceeds with the configured default order.
func TestRequestDeliveryLanguageFallsBackOnMalformedRanges(t *testing.T) {
	for _, header := range []string{"en, EN", "*;q=0.5, *;q=0.4", "fi-FI;q=nope"} {
		c, service := fixture(t)
		c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
		h, err := magiclinkhttp.NewRequestHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		r := request(body)
		r.Header.Set("Accept-Language", header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || service.calls != 1 || !slices.Equal(service.last.DeliveryLocales, []string{"en", "fi"}) {
			t.Fatal("a malformed template language failed or selected a template", header, w.Code, service.last.DeliveryLocales)
		}
	}
}

// cancelingSource cancels the request while the consume rate source reads.
type cancelingSource struct {
	*consumeWork
	cancel context.CancelFunc
}

func (s cancelingSource) ConsumeRateSource(ctx context.Context, r magiclink.ConsumeRequest) (identity.UserID, string, time.Duration, error) {
	s.cancel()
	return s.consumeWork.ConsumeRateSource(ctx, r)
}

// Malformed consume input and transport are refused before consumption with
// their typed codes, and a request canceled during the source read is an
// outage, never a consumption.
func TestConsumeDecodeRefusesMalformedInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request) *http.Request
		body   func(string) string
		status int
		code   string
	}{
		{"nested path", func(r *http.Request) *http.Request { r.URL.Path += "/x"; r.RequestURI = r.URL.Path; return r }, nil, http.StatusNotFound, "not_found"},
		{"authorization", func(r *http.Request) *http.Request { r.Header.Set("Authorization", "Bearer x"); return r }, nil, http.StatusBadRequest, "invalid_request"},
		{"csrf header", func(r *http.Request) *http.Request { r.Header.Set("X-CSRF-Token", "x"); return r }, nil, http.StatusBadRequest, "invalid_request"},
		{"foreign host", func(r *http.Request) *http.Request { r.Host = "unknown.example"; return r }, nil, http.StatusMisdirectedRequest, "misdirected_request"},
		{"plaintext", func(r *http.Request) *http.Request { r.TLS = nil; r.URL.Scheme = "http"; return r }, nil, http.StatusForbidden, "https_required"},
		{"null token", nil, func(raw string) string { return withField(t, raw, "token", nil) }, http.StatusBadRequest, "invalid_request"},
		{"malformed flow", nil, func(raw string) string { return withField(t, raw, "preAuthID", "not-a-flow") }, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, work, raw := consumeFixture(t)
			h, err := magiclinkhttp.NewConsumeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			if tc.body != nil {
				raw = tc.body(raw)
			}
			r := consumeRequest(raw)
			if tc.change != nil {
				r = tc.change(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Set-Cookie") != "" || work.calls != 0 || work.reads != 0 {
				t.Fatal("malformed consume input reached native work or lost its status", w.Code, w.Body.String())
			}
			if strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") && errorCode(t, w) != tc.code {
				t.Fatal("malformed consume input lost its code", w.Body.String())
			}
		})
	}
	t.Run("canceled during source read", func(t *testing.T) {
		c, work, raw := consumeFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.Service = cancelingSource{consumeWork: work, cancel: cancel}
		h, err := magiclinkhttp.NewConsumeHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, consumeRequest(raw).WithContext(ctx))
		if w.Code != http.StatusServiceUnavailable || work.calls != 0 || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("a canceled source read consumed or answered", w.Code, w.Body.String())
		}
	})
}
