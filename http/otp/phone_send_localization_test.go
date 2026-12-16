package otphttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
)

const phoneSendLocalizationBody = `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"2025550123"}`

func phoneSendLocalizationFixture(t *testing.T) (otphttp.PhoneSigninSendConfig, *phoneSigninOwner, *http.Request) {
	t.Helper()
	base, generic, r := sendFixture(t)
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64, AllowNational: true, DefaultRegion: "US"})
	if err != nil {
		t.Fatal(err)
	}
	owner := &phoneSigninOwner{t: t, send: generic.result}
	r.URL.Path = "/v1/phone/send-signin"
	r.RequestURI = r.URL.RequestURI()
	r.Body = io.NopCloser(strings.NewReader(phoneSendLocalizationBody))
	r.ContentLength = int64(len(phoneSendLocalizationBody))
	config := otphttp.PhoneSigninSendConfig{Network: base.Network, Service: owner, Policy: policy, Rate: base.Rate, Origin: base.Origin, FlowCookie: base.FlowCookie, Device: base.Device, ActorID: base.ActorID, PolicyRevision: base.PolicyRevision, Now: base.Now, MaximumDuration: base.MaximumDuration}
	return config, owner, r
}

type phoneSendLocalizationFailure struct {
	*phoneSigninOwner
	err error
}

func (s phoneSendLocalizationFailure) SendSignin(ctx context.Context, r phone.SigninSendRequest) (otp.SendResult, error) {
	result, err := s.phoneSigninOwner.SendSignin(ctx, r)
	if err != nil {
		return result, err
	}
	return result, s.err
}

func TestPhoneSendLocalizationPreservesPublicOutcomeAndCustody(t *testing.T) {
	for _, mode := range []string{"unknown", "not-committed", "committed-error", "conflict", "in-progress", "invalid-input", "origin", "method"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, template := phoneSendLocalizationFixture(t)
			wantNativeCalls := 2
			switch mode {
			case "unknown":
				owner.send.Outcome = identity.CommitOutcomeUnknown
			case "not-committed":
				owner.send.Outcome = identity.CommitOutcomeNotCommitted
			case "committed-error":
				c.Service = phoneSendLocalizationFailure{phoneSigninOwner: owner, err: errors.New("private phone/provider diagnostic")}
			case "conflict":
				owner.send.Outcome = identity.CommitOutcomeConflict
			case "in-progress":
				owner.send.Outcome, owner.send.RetryAfter = identity.CommitOutcomeInProgress, 2*time.Second
			default:
				wantNativeCalls = 0
			}
			var baseline map[string]any
			var baselineHeaders http.Header
			var baselineStatus int
			for _, selected := range []bool{false, true} {
				r := template.Clone(t.Context())
				r.Body = io.NopCloser(strings.NewReader(phoneSendLocalizationBody))
				r.Header.Set("Accept-Language", "fi")
				switch mode {
				case "invalid-input":
					r.URL.RawQuery = "extra=value"
				case "origin":
					r.Header.Set("Origin", "https://foreign.example")
				case "method":
					r.Method = http.MethodGet
				}
				var h http.Handler
				var err error
				if selected {
					h, err = otphttp.NewPhoneSigninSendHandlerWithLocalization(c, sendLocalization(t))
				} else {
					h, err = otphttp.NewPhoneSigninSendHandler(c)
				}
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var out map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				if selected {
					if out["message"] != "fi: "+out["error"].(string) || w.Header().Get("Content-Language") != "fi" || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("phone Send did not localize its fixed public classification", out)
					}
					delete(out, "message")
					if w.Code != baselineStatus || !reflect.DeepEqual(out, baseline) {
						t.Fatal("localization changed phone Send's original outcome", baselineStatus, w.Code, baseline, out)
					}
					for _, header := range []string{"Allow", "Retry-After", "Cache-Control", "Content-Type", "X-Content-Type-Options"} {
						if w.Header().Get(header) != baselineHeaders.Get(header) {
							t.Fatal("localization changed a problem header", header)
						}
					}
				} else {
					if out["message"] != nil || w.Header().Get("Content-Language") != "" {
						t.Fatal("default phone Send gained localization")
					}
					baseline, baselineHeaders, baselineStatus = out, w.Header().Clone(), w.Code
				}
				if w.Code < 400 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
					t.Fatal("phone Send error changed status or delivered credentials")
				}
				for _, private := range []string{"2025550123", "+12025550123", "AQEBAQEBAQEBAQEBAQEBAQ", "private", "parameters"} {
					if strings.Contains(w.Body.String(), private) {
						t.Fatal("phone Send localization disclosed request or provider data")
					}
				}
			}
			if owner.sends != wantNativeCalls || owner.sources != 0 || owner.attempts != 0 {
				t.Fatal("localization retried, authenticated or consumed phone credentials")
			}
			if wantNativeCalls != 0 {
				number, err := owner.lastSend.Number.Record()
				if err != nil || number.E164 != "+12025550123" || owner.lastSend.TenantID != "tenant-a" || owner.lastSend.Network != "198.51.100.7" || owner.lastSend.Device == "" {
					t.Fatal("localization changed the native canonical phone scope")
				}
			}
		})
	}
}

func TestPhoneSendLocalizationUsesExistingBoundedHeaderPolicy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"region", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"cookie-is-not-authority", nil, "en"},
		{"malformed", []string{"fi;q=private"}, "en"},
		{"duplicate", []string{"fi", "en"}, "en"},
		{"oversized", []string{strings.Repeat("x", 4097)}, "en"},
		{"excluded", []string{"*;q=0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, r := phoneSendLocalizationFixture(t)
			owner.send.Outcome = identity.CommitOutcomeUnknown
			h, err := otphttp.NewPhoneSigninSendHandlerWithLocalization(c, sendLocalization(t))
			if err != nil {
				t.Fatal(err)
			}
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, language := range tc.languages {
				r.Header.Add("Accept-Language", language)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusServiceUnavailable || out["error"] != "unavailable" || out["commitOutcome"] != "unknown" || out["commandID"] != string(owner.send.CommandID) || w.Header().Get("Content-Language") != tc.locale || owner.sends != 1 || owner.attempts != 0 {
				t.Fatal("language negotiation changed phone authority or original outcome", out)
			}
			if tc.locale == "" && out["message"] != nil || tc.locale != "" && out["message"] != tc.locale+": unavailable" {
				t.Fatal("phone Send deviated from the existing public locale policy", out)
			}
		})
	}
}

func TestPhoneSendLocalizationLeavesSuccessAndDefaultServerUnchanged(t *testing.T) {
	c, owner, template := phoneSendLocalizationFixture(t)
	var baseline string
	for _, selected := range []bool{false, true} {
		var h http.Handler
		var err error
		if selected {
			h, err = otphttp.NewPhoneSigninSendHandlerWithLocalization(c, sendLocalization(t))
		} else {
			h, err = otphttp.NewPhoneSigninSendHandler(c)
		}
		if err != nil {
			t.Fatal(err)
		}
		r := template.Clone(t.Context())
		r.Body = io.NopCloser(strings.NewReader(phoneSendLocalizationBody))
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusAccepted || w.Header().Get("Content-Language") != "" || w.Header().Get("Vary") != "" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
			t.Fatal("successful phone Send acquired localization or credential delivery")
		}
		if selected && w.Body.String() != baseline {
			t.Fatal("localization changed enumeration-safe acceptance")
		}
		baseline = w.Body.String()
	}
	if owner.sends != 2 || owner.sources != 0 || owner.attempts != 0 {
		t.Fatal("localization changed the native operation")
	}

	// An existing combined phone feature does not implicitly opt in, including
	// when its server receives a supported language header.
	signin, _, _ := fixture(t)
	owner.config, owner.channel, owner.kind = signin, otp.ChannelSMS, identity.IdentifierPhone
	signin.Service, signin.Source = owner, owner
	recovery, _, _, original := recoveryFixture(t)
	history := &phoneHistoryOwner{t: t, result: original}
	recovery.Service = history
	feature, err := otphttp.NewPhoneSigninFeature(c, signin, recovery)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Phone", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	owner.send.Outcome = identity.CommitOutcomeUnknown
	r := template.Clone(t.Context())
	r.Body = io.NopCloser(strings.NewReader(phoneSendLocalizationBody))
	r.Header.Set("Accept-Language", "fi")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusServiceUnavailable || out["message"] != nil || out["error"] != "unavailable" || w.Header().Get("Content-Language") != "" || owner.sends != 3 || owner.sources != 0 || owner.attempts != 0 || history.calls != 0 {
		t.Fatal("default phone server gained localization or invoked another owner", out)
	}
}

func TestPhoneSendLocalizationRejectsParameterBearingCatalog(t *testing.T) {
	c, owner, _ := phoneSendLocalizationFixture(t)
	config := sendLocalization(t)
	config.Catalogs[0].Messages[0].Template = `{{value "number" "plain-text"}}`
	config.Catalogs[0].Messages[0].Placeholders = []i18n.ParameterSpec{{Name: "number", Kind: identity.AttributeString, Context: i18n.ParameterPlainText}}
	if _, err := otphttp.NewPhoneSigninSendHandlerWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) || owner.sends != 0 {
		t.Fatal("phone Send accepted a parameter-bearing public message or invoked native work", err)
	}
}
