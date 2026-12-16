package otphttp_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
)

// The transport owns negotiation and dispatch, not native issuance or rendering.
// Native SendWithLocales and Reference composition have separate integration proof.
type deliveryLocaleSendOwner struct {
	*sendOwner
	selectedCalls int
	locales       []string
}

func (s *deliveryLocaleSendOwner) SendWithLocales(ctx context.Context, request otp.SendRequest, locales []string) (otp.SendResult, error) {
	s.selectedCalls++
	s.locales = slices.Clone(locales)
	return s.sendOwner.Send(ctx, request)
}

func TestSendDeliveryLocalesSelectsOnlySupportedRequestLanguages(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers []string
		want    []string
	}{
		{"region-and-weight", []string{"fi-FI,en;q=0.5"}, []string{"fi"}},
		{"one-requested", []string{"fi-FI"}, []string{"fi"}},
		{"weighted", []string{"en;q=0.2,fi;q=0.9"}, []string{"fi"}},
		{"excluded-fallback", []string{"fi,en;q=0"}, []string{"fi"}},
		{"canonical-alias", []string{"iw"}, []string{"he"}},
		{"positive-wildcard", []string{"*;q=0.5"}, []string{"en"}},
		{"wildcard-excludes-language", []string{"en;q=0,*;q=0.5"}, []string{"fi"}},
		{"absent", nil, nil},
		{"unsupported", []string{"de"}, nil},
		{"unsupported-with-exclusion", []string{"de,en;q=0"}, nil},
		{"exclusion-only", []string{"fi;q=0"}, nil},
		{"malformed", []string{"fi;q=broken"}, nil},
		{"multiple-headers", []string{"fi", "en"}, nil},
		{"equivalent-duplicate", []string{"fi,FI;q=0.5"}, nil},
		{"overbound-bytes", []string{strings.Repeat("x", 4097)}, nil},
		{"overbound-ranges", []string{strings.Repeat("fi,", 32) + "en"}, nil},
		{"all-excluded", []string{"*;q=0"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, base, r := sendFixture(t)
			owner := &deliveryLocaleSendOwner{sendOwner: base}
			c.Service = owner
			supported := []string{"en", "fi", "he"}
			selected, err := otphttp.SelectEmailSigninSendDeliveryLocales(c, supported)
			if err != nil {
				t.Fatal(err)
			}
			supported[1] = "de" // Startup selection must own its supported set.
			h, err := otphttp.NewEmailSigninSendHandler(selected)
			if err != nil {
				t.Fatal(err)
			}
			if owner.calls != 0 {
				t.Fatal("construction dispatched delivery")
			}
			for _, header := range tc.headers {
				r.Header.Add("Accept-Language", header)
			}
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out otphttp.SendResponse
			if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Accepted || out.CommitOutcome != "committed" || out.CommandID != base.result.CommandID {
				t.Fatalf("changed native acceptance: %d", w.Code)
			}
			if owner.calls != 1 || !slices.Equal(owner.locales, tc.want) {
				t.Fatalf("delivery languages = %v, want %v; calls = %d", owner.locales, tc.want, owner.calls)
			}
			if len(tc.want) != 0 && owner.selectedCalls != 1 {
				t.Fatal("negotiated delivery did not use native SendWithLocales")
			}
			if len(tc.want) == 0 && owner.selectedCalls != 0 {
				t.Fatal("nonmatching hint replaced legacy native Send")
			}
			if base.last.UserID != "" || base.last.Channel != otp.ChannelEmail || base.last.Purpose != otp.PurposeSignin || base.last.TargetID != c.TargetID || base.last.Destination.Value() != "user@xn--fa-hia.de" {
				t.Fatal("delivery negotiation changed anonymous Send intent")
			}
			if len(w.Result().Cookies()) != 0 || w.Header().Get("Content-Language") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("delivery negotiation changed response or stored a preference")
			}
		})
	}
}

func TestSendDeliveryLocalesRemainOptInAndComposeWithErrorLocalization(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "selected"}[selected], func(t *testing.T) {
			c, base, r := sendFixture(t)
			owner := &deliveryLocaleSendOwner{sendOwner: base}
			c.Service = owner
			if selected {
				var err error
				c, err = otphttp.SelectEmailSigninSendDeliveryLocales(c, []string{"en", "fi"})
				if err != nil {
					t.Fatal(err)
				}
			}
			base.result.Outcome = identity.CommitOutcomeUnknown
			f, err := otphttp.NewEmailSigninSendFeatureWithLocalization(c, sendLocalization(t))
			if err != nil {
				t.Fatal(err)
			}
			h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Accept-Language", "fi")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out map[string]any
			if w.Code != 503 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["message"] != "fi: unavailable" || out["error"] != "unavailable" || out["commitOutcome"] != "unknown" || w.Header().Get("Content-Language") != "fi" || owner.calls != 1 {
				t.Fatal("delivery selection displaced public error localization", w.Code)
			}
			wantCalls := 0
			if selected {
				wantCalls = 1
			}
			if owner.selectedCalls != wantCalls {
				t.Fatal("delivery language selection was not opt-in")
			}
		})
	}
}

func TestSendDeliveryLocalesPreserveAdmissionAndFrozenDecode(t *testing.T) {
	for _, mode := range []string{"missing-flow", "csrf-origin", "rate", "before-admit-denied", "before-handler-header-mutation"} {
		t.Run(mode, func(t *testing.T) {
			c, base, r := sendFixture(t)
			owner := &deliveryLocaleSendOwner{sendOwner: base}
			c.Service = owner
			c, err := otphttp.SelectEmailSigninSendDeliveryLocales(c, []string{"en", "fi"})
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Accept-Language", "fi")
			var middleware []identityhttp.MiddlewareDescriptor
			switch mode {
			case "missing-flow":
				r.Header.Del("Cookie")
			case "csrf-origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "before-admit-denied":
				middleware = []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareAfterAuth, func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
					w.WriteHeader(http.StatusForbidden)
				})}
			case "before-handler-header-mutation":
				middleware = []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareBeforeHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
					r.Header.Set("Accept-Language", "en")
					next.ServeHTTP(w, r)
				})}
			}
			h, err := otphttp.NewEmailSigninSendHandlerWithMiddleware(c, middleware)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "rate" {
				for range 5 {
					copy := r.Clone(t.Context())
					copy.Body = io.NopCloser(strings.NewReader(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`))
					w := httptest.NewRecorder()
					h.ServeHTTP(w, copy)
					if w.Code != 202 {
						t.Fatal("rate fixture did not reach delivery", w.Code)
					}
				}
				owner.calls, owner.selectedCalls = 0, 0
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if mode == "before-handler-header-mutation" {
				if w.Code != 202 || owner.selectedCalls != 1 || !slices.Equal(owner.locales, []string{"fi"}) {
					t.Fatal("middleware changed the decoded language selection", w.Code, owner.locales)
				}
			} else if w.Code < 400 || owner.calls != 0 || owner.selectedCalls != 0 {
				t.Fatal("delivery bypassed original admission", w.Code)
			}
			if len(w.Result().Cookies()) != 0 {
				t.Fatal("anonymous route minted stored preference or credentials")
			}
		})
	}
}

func TestSendDeliveryLocalesValidateNativeCollaborationAtStartup(t *testing.T) {
	for _, supported := range [][]string{nil, {}, {"EN"}, {"en", "en"}, {"not_a_tag"}, {"en", "fi", "de", "he", "sv", "fr", "it", "es", "nl"}} {
		c, base, _ := sendFixture(t)
		owner := &deliveryLocaleSendOwner{sendOwner: base}
		c.Service = owner
		if _, err := otphttp.SelectEmailSigninSendDeliveryLocales(c, supported); err == nil || owner.calls != 0 {
			t.Fatal("invalid supported locale set escaped startup validation")
		}
	}
	c, owner, _ := sendFixture(t)
	if _, err := otphttp.SelectEmailSigninSendDeliveryLocales(c, []string{"en", "fi"}); err == nil || owner.calls != 0 {
		t.Fatal("legacy-only owner accepted native locale selection")
	}
}
