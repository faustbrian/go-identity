package magiclinkhttp_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/magiclink"
)

// requestCounts is what the owner and the shared rate backend observed.
type requestCounts struct{ reads, calls, rate int }

// assertRequestRefused pins the exact refusal: status, public code, commit
// outcome, the owner and rate calls, and no credential header.
func assertRequestRefused(t *testing.T, w *httptest.ResponseRecorder, work *work, status int, code, outcome string, want requestCounts) map[string]json.RawMessage {
	t.Helper()
	var out magiclinkhttp.RequestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("request response is not JSON", err, w.Body.String())
	}
	if w.Code != status || out.Error != code || out.CommitOutcome != outcome || out.Accepted {
		t.Fatalf("status=%d code=%q outcome=%q accepted=%t, want %d %q %q", w.Code, out.Error, out.CommitOutcome, out.Accepted, status, code, outcome)
	}
	if got := (requestCounts{work.reads, work.calls, work.rate.calls}); got != want {
		t.Fatalf("owner and rate calls = %+v, want %+v", got, want)
	}
	assertRequestErrorCustody(t, w)
	return requestErrorDocument(t, w)
}

// A service that answers with a command other than the one requested.
type foreignCommandWork struct{ *work }

func (s foreignCommandWork) Request(ctx context.Context, r magiclink.RequestRequest) (magiclink.RequestResult, error) {
	if _, err := s.work.Request(ctx, r); err != nil {
		return magiclink.RequestResult{}, err
	}
	return magiclink.RequestResult{CommandID: "BQUFBQUFBQUFBQUFBQUFBQ", Outcome: identity.CommitOutcomeUnknown}, nil
}

// An unknown outcome bound to a foreign command is not the caller's pending
// command, so it answers 503 rather than inviting a repeat.
func TestCoverageRequestForeignPendingCommandIsUnavailable(t *testing.T) {
	c, work := fixture(t)
	c.Service = foreignCommandWork{work}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	document := assertRequestRefused(t, w, work, http.StatusServiceUnavailable, "unavailable", "unknown", requestCounts{1, 1, 2})
	if string(document["commandID"]) != `"BQUFBQUFBQUFBQUFBQUFBQ"` {
		t.Fatal("the refusal changed the owner command", string(document["commandID"]))
	}
}

// zeroEntropy reads only zero bytes, which command identifiers refuse.
type zeroEntropy struct{}

func (zeroEntropy) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// A correlation identifier that cannot be drawn refuses before the owner runs.
// It replaces crypto/rand.Reader, so it must not call t.Parallel().
func TestCoverageRequestCorrelationEntropyFailureIsUnavailable(t *testing.T) {
	c, work := fixture(t)
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	original := rand.Reader
	rand.Reader = zeroEntropy{}
	t.Cleanup(func() { rand.Reader = original })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	rand.Reader = original
	assertRequestRefused(t, w, work, http.StatusServiceUnavailable, "unavailable", "none", requestCounts{0, 0, 0})
}

// A request that explicitly excludes every delivery locale is refused before
// the owner runs.
func TestCoverageRequestExcludingEveryDeliveryLocaleRefuses(t *testing.T) {
	c, work := fixture(t)
	c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	r.Header.Set("Accept-Language", "*;q=0")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertRequestRefused(t, w, work, http.StatusBadRequest, "invalid_request", "none", requestCounts{0, 0, 0})
}

// Localized error text falls back to the default locale on malformed language
// ranges and to the plain envelope when no locale is acceptable or the
// escaped message would exceed the response bound.
func TestCoverageRequestLocalizedErrorFallbacks(t *testing.T) {
	oversized := requestErrorLocalization(t)
	var messages []i18n.Message
	for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "denied", "unavailable", "conflict", "in_progress", "unknown"} {
		messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.magic-link.request." + code), Template: strings.Repeat("<", 8192)})
	}
	catalog, err := i18n.NewCatalog("en", messages)
	if err != nil {
		t.Fatal(err)
	}
	oversized.Catalogs = []i18n.Catalog{catalog}
	for _, tc := range []struct {
		name         string
		localization magiclinkhttp.RequestLocalizationConfig
		language     string
		message      string
		locale       string
	}{
		{"duplicate ranges use the default", requestErrorLocalization(t), "fi, FI;q=0.5", "The request could not be completed: invalid_request", "en"},
		{"every locale excluded", requestErrorLocalization(t), "*;q=0", "", ""},
		{"escaped message over the bound", oversized, "en", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, work := fixture(t)
			c.Localization = &tc.localization
			h, err := magiclinkhttp.NewRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := request(`{}`)
			r.Header.Set("Accept-Language", tc.language)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			document := assertRequestRefused(t, w, work, http.StatusBadRequest, "invalid_request", "none", requestCounts{0, 0, 0})
			var message string
			if raw, ok := document["message"]; ok {
				if err := json.Unmarshal(raw, &message); err != nil {
					t.Fatal(err)
				}
			}
			if message != tc.message || w.Result().Header.Get("Content-Language") != tc.locale || w.Result().Header.Get("Vary") != "Accept-Language" {
				t.Fatalf("message=%q language=%q vary=%q", message, w.Result().Header.Get("Content-Language"), w.Result().Header.Get("Vary"))
			}
		})
	}
}

// A trusted origin that is not canonical, or catalogs that do not compile,
// refuse construction.
func TestCoverageRequestRefusesInvalidConfiguration(t *testing.T) {
	for name, bend := range map[string]func(*magiclinkhttp.RequestConfig){
		"noncanonical origin": func(c *magiclinkhttp.RequestConfig) { c.Origin = "https://TENANT.example" },
		"no catalogs": func(c *magiclinkhttp.RequestConfig) {
			c.Localization = &magiclinkhttp.RequestLocalizationConfig{DefaultLocale: "en"}
		},
	} {
		c, work := fixture(t)
		bend(&c)
		h, err := magiclinkhttp.NewRequestHandler(c)
		if h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) || work.reads != 0 || work.calls != 0 {
			t.Fatal("invalid request configuration constructed", name, err)
		}
	}
}

// A malformed middleware descriptor refuses construction of either route.
func TestCoverageHandlersRefuseMalformedMiddleware(t *testing.T) {
	malformed := []identityhttp.MiddlewareDescriptor{{Owner: "identity/magiclink"}}
	c, work := fixture(t)
	if h, err := magiclinkhttp.NewRequestHandlerWithMiddleware(c, malformed); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) || work.reads != 0 || work.calls != 0 {
		t.Fatal("request bound malformed middleware", err)
	}
	cc, consuming, _ := consumeFixture(t)
	if h, err := magiclinkhttp.NewConsumeHandlerWithMiddleware(cc, malformed); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) || consuming.reads != 0 || consuming.calls != 0 {
		t.Fatal("consume bound malformed middleware", err)
	}
}

// A composed native request the native bound refuses fails before the owner
// runs. The constructor refuses such an actor, so only the seam reaches it.
func TestCoverageRequestNativeRefusalStopsBeforeOwner(t *testing.T) {
	magiclinkhttp.OverrideNativeRequestActor(t, identity.ActorID(strings.Repeat("a", 129)))
	c, work := fixture(t)
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	assertRequestRefused(t, w, work, http.StatusBadRequest, "invalid_request", "none", requestCounts{0, 0, 0})
}
