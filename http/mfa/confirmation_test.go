package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
)

func TestConfirmationHTTPRequiresNativeCookieComposition(t *testing.T) {
	if h, err := NewEnrollmentConfirmationHandler(EnrollmentConfirmationConfig{}); err == nil || h != nil {
		t.Fatal("unconfigured confirmation acquired mutation authority")
	}
}

func TestConfirmationFeatureRejectsMissingNativeOwners(t *testing.T) {
	if _, err := NewFeature(FeatureConfig{EnrollmentConfirmation: &EnrollmentConfirmationConfig{}}); err == nil {
		t.Fatal("missing native confirmation exposed shared verify operation")
	}
}

type confirmationOwner struct {
	reads, calls int
	until        time.Time
	result       mfa.TotpVerifyResult
	err          error
	last         mfa.TotpVerifyRequest
	after        func()
}

func (o *confirmationOwner) EnrollmentConfirmationRateSource(ctx context.Context, r mfa.TotpVerifyRequest) (time.Duration, time.Time, error) {
	o.reads++
	o.last = r
	if r.Validate() != nil {
		panic("invalid native confirmation custody")
	}
	return time.Minute, o.until, nil
}
func (o *confirmationOwner) TotpVerify(ctx context.Context, r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
	o.calls++
	o.last = r
	if r.Validate() != nil {
		panic("invalid protected confirmation")
	}
	if o.after != nil {
		o.after()
	}
	return o.result, o.err
}
func (*confirmationOwner) RecoverTotpVerify(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (mfa.TotpVerifyResult, error) {
	return mfa.TotpVerifyResult{}, identity.UnavailableError{}
}

func TestConfirmationHTTPUsesClosedEnrollmentVariantAndNoSessionDelivery(t *testing.T) {
	for _, mode := range []string{"success", "unknown", "in-progress", "unknown-outage", "unknown-denied", "denied", "expired", "missing-variant", "duplicate-variant", "login-fields"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, clock, r := uriFixture(t)
			factor, _ := identity.NewCommandID()
			command, _ := identity.NewCommandID()
			owner := &confirmationOwner{until: clock.now.Add(10 * time.Second), result: mfa.TotpVerifyResult{Outcome: identity.CommitOutcomeCommitted, Enrollment: mfa.Enrollment{ID: mfa.EnrollmentID(factor), FactorMethod: "totp", Version: 2}}}
			rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &strictRate{}, Namespace: "confirmation-test", Key: [32]byte{2}, Now: clock.Now, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { rate.Close() })
			config := EnrollmentConfirmationConfig{Network: c.Network, Sessions: c.Sessions, Service: owner, Rate: rate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}
			r.URL.Path = "/v1/mfa/totp-verify"
			r.RequestURI = r.URL.RequestURI()
			r.Header.Set("X-MFA-Variant", "enrollment")
			body := `{"commandID":"` + string(command) + `","factorID":"` + string(factor) + `","code":"123456"}`
			switch mode {
			case "unknown":
				owner.result.Outcome = identity.CommitOutcomeUnknown
			case "in-progress":
				owner.result.Outcome = identity.CommitOutcomeInProgress
				owner.err = identity.InProgressError{CommandID: command, RetryAfter: 2 * time.Second}
			case "unknown-outage":
				owner.result.Outcome = identity.CommitOutcomeUnknown
				owner.err = identity.UnavailableError{}
			case "unknown-denied":
				owner.result.Outcome = identity.CommitOutcomeUnknown
				owner.err = identity.ForbiddenError{}
			case "denied":
				owner.err = identity.ForbiddenError{}
			case "expired":
				owner.after = func() { clock.now = owner.until }
			case "missing-variant":
				r.Header.Del("X-MFA-Variant")
			case "duplicate-variant":
				r.Header["X-MFA-Variant"] = []string{"enrollment", "enrollment"}
			case "login-fields":
				body = strings.TrimSuffix(body, "}") + `,"challengeID":"foreign"}`
			}
			r.Body = ioBody(body)
			r.ContentLength = int64(len(body))
			h, err := NewEnrollmentConfirmationHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			w.Header().Set("Set-Cookie", "injected")
			h.ServeHTTP(w, r)
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("confirmation issued session or cacheable output")
			}
			if mode == "success" {
				if w.Code != 200 || owner.calls != 1 || owner.last.Enrollment == nil || !strings.Contains(w.Body.String(), `"activated":true`) {
					t.Fatal("native activation not delivered", w.Code)
				}
				for _, combined := range []bool{false, true} {
					selection := FeatureConfig{EnrollmentConfirmation: &config}
					if combined {
						login, _, _, _ := handlerFixture(t)
						selection.TOTPVerify = &login
					}
					feature, err := NewFeature(selection)
					if err != nil {
						t.Fatal("confirmation feature rejected", err)
					}
					ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
					if err != nil || len(ops) != 1 {
						t.Fatal("shared verify route duplicated", err)
					}
					_, _, err = identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Confirmation", Version: "1"}}, ops, nil)
					if err != nil {
						t.Fatal("selected confirmation wire/router invalid", err)
					}
				}
			} else if w.Code == 200 || strings.Contains(w.Body.String(), `"activated":true`) {
				t.Fatal("invalid result delivered activation", mode, w.Code)
			}
			if mode == "in-progress" && (w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"commitOutcome":"in_progress"`) || !strings.Contains(w.Body.String(), `"commandID":"`+string(command)+`"`) || w.Header().Get("Retry-After") != "2" || w.Header().Get("Set-Cookie") != "") {
				t.Fatal("an in-progress confirmation was not a credential-free 202 with its retry", w.Code, w.Body.String())
			}
			if mode == "unknown-outage" && (w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"commitOutcome":"unknown"`) || w.Header().Get("Set-Cookie") != "") {
				t.Fatal("an unknown confirmation beside an outage was not 202", w.Code, w.Body.String())
			}
			if mode == "unknown-denied" && w.Code != http.StatusForbidden {
				t.Fatal("a definite confirmation denial lost its status", w.Code, w.Body.String())
			}
			if mode == "unknown" && (w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"commitOutcome":"unknown"`) || !strings.Contains(w.Body.String(), `"commandID":"`+string(command)+`"`) || w.Header().Get("Set-Cookie") != "") {
				t.Fatal("an unknown confirmation was not a credential-free 202", w.Code, w.Body.String())
			}
			if (mode == "missing-variant" || mode == "duplicate-variant" || mode == "login-fields") && (owner.calls != 0 || owner.reads != 0) {
				t.Fatal("alternate variant acquired custody")
			}
		})
	}
}

// Both variants of the verify route publish 202 for an unknown or running
// completion, alone and combined.
func TestVerifyWiresDeclareAccepted(t *testing.T) {
	login := &TOTPVerifyConfig{Origin: "https://tenant.example", CallbackURL: "https://tenant.example/login"}
	confirm := &EnrollmentConfirmationConfig{TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}}
	for name, wire := range map[string]*identityhttp.WireOperation{
		"login":        totpWire(*login),
		"confirmation": confirmationWire(*confirm),
		"combined":     combinedVerifyWire(FeatureConfig{TOTPVerify: login, EnrollmentConfirmation: confirm}),
	} {
		var definition struct {
			Responses map[string]struct {
				Description string `json:"description"`
			} `json:"responses"`
		}
		if err := json.Unmarshal(wire.Definition, &definition); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(definition.Responses["202"].Description, "repeat the same commandID") {
			t.Fatal("verify wire lacks the 202 outcome", name, definition.Responses["202"].Description)
		}
	}
}
