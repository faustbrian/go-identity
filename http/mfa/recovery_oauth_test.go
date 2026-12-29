package mfahttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func oauthRecoveryFixture(t *testing.T) (RecoveryUseConfig, *recoveryNative, string, *http.Cookie) {
	t.Helper()
	base, totp, body, device := handlerFixture(t)
	owner := &recoveryNative{rate: totp.rate}
	var values map[string]any
	if err := json.Unmarshal([]byte(body), &values); err != nil || values == nil {
		t.Fatal("recovery fixture body malformed", err)
	}
	values["continuationID"] = values["challengeID"]
	for _, field := range []string{"challengeID", "factorID", "trustDevice", "code"} {
		delete(values, field)
	}
	values["recoveryCode"] = "synthetic-recovery-code"
	encoded, _ := json.Marshal(values)
	return RecoveryUseConfig{Network: base.Network, Service: owner, Rate: base.Rate, Origin: base.Origin, CallbackURL: base.CallbackURL, SessionCookie: base.SessionCookie, Device: base.Device, ActorID: base.ActorID, PolicyRevision: base.PolicyRevision, Audience: base.Audience, Now: base.Now, MaximumDuration: base.MaximumDuration}, owner, string(encoded), device
}

func recoveryRequest(t *testing.T, c RecoveryUseConfig, body string, device *http.Cookie, variants ...string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/recovery-use", strings.NewReader(body))
	r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", string(c.Origin))
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
	r.AddCookie(device)
	for _, v := range variants {
		r.Header.Add("X-MFA-Variant", v)
	}
	return r
}

// The real OAuth recovery arm, reached through the feature's route, owns the
// singleton X-MFA-Variant: oauth value; beside the original-primary arm an
// absent header still reaches that arm, and other values reach neither.
func TestOAuthRecoveryArmReachesNativeOnlyUnderTheOAuthVariant(t *testing.T) {
	route := func(t *testing.T, features FeatureConfig) http.Handler {
		t.Helper()
		feature, err := NewFeature(features)
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range ops {
			if op.Record.OperationID == "identity.mfa.recovery-use" {
				return op.Handler
			}
		}
		t.Fatal("recovery route missing")
		return nil
	}
	for _, row := range []struct {
		name         string
		variant      []string
		oauth, login bool
	}{
		{"oauth", []string{"oauth"}, true, false},
		{"absent", nil, false, true},
		{"other", []string{"password"}, false, false},
		{"duplicate", []string{"oauth", "oauth"}, false, false},
		{"case", []string{"OAuth"}, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			oauthConfig, oauthOwner, body, device := oauthRecoveryFixture(t)
			loginConfig, loginOwner, loginBody, loginDevice := oauthRecoveryFixture(t)
			h := route(t, FeatureConfig{RecoveryUse: &loginConfig, OAuthRecoveryUse: &oauthConfig})
			// Each request carries the browser of the arm it targets, so only
			// the dispatch decides which owner it reaches.
			r := recoveryRequest(t, oauthConfig, body, device, row.variant...)
			if row.login {
				r = recoveryRequest(t, loginConfig, loginBody, loginDevice, row.variant...)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if (oauthOwner.calls > 0) != row.oauth {
				t.Fatal("OAuth recovery native reach", row.variant, oauthOwner.calls)
			}
			// Beside the OAuth arm the original arm still answers an absent
			// header, and only that header.
			if (loginOwner.calls > 0) != row.login {
				t.Fatal("original-primary recovery arm reach", row.variant, loginOwner.calls)
			}
		})
	}
	c, owner, body, device := oauthRecoveryFixture(t)
	h := route(t, FeatureConfig{OAuthRecoveryUse: &c})
	h.ServeHTTP(httptest.NewRecorder(), recoveryRequest(t, c, body, device))
	if owner.calls != 0 {
		t.Fatal("the OAuth recovery arm answered an absent variant")
	}
}

// The OAuth recovery arm delivers only an OAuth-primary recovery-code
// session, and the original-primary arm never delivers one.
func TestRecoveryDeliveryNeverSubstitutesOAuthPrimary(t *testing.T) {
	for _, selected := range []string{"password", "oauth"} {
		for _, returned := range []string{"password", "oauth"} {
			t.Run(selected+"/"+returned, func(t *testing.T) {
				c, owner, body, device := oauthRecoveryFixture(t)
				c.PasswordPrimary = selected == "password"
				owner.result = func(r mfa.RecoveryUseRequest) (mfa.RecoveryUseResult, error) {
					base := TOTPVerifyConfig{PasswordPrimary: returned == "password", OAuthPrimary: returned == "oauth", Now: c.Now, Audience: c.Audience, SessionCookie: c.SessionCookie}
					issued := issuance(t, base, mfa.TotpVerifyRequest{TenantID: r.TenantID, CommandID: r.CommandID, ChallengeID: mfa.ChallengeID(r.ContinuationID), FactorID: "BAQEBAQEBAQEBAQEBAQEBA"})
					factor, _ := issued.Session.Session.MFAAuthentication().Bindings()
					factor.Method, factor.RecoverySetID, factor.RecoverySetVersion = "recovery-code", "BQUFBQUFBQUFBQUFBQUFBQ", 1
					metadata, err := session.NewMFAAuthentication(factor)
					if err != nil {
						t.Fatal(err)
					}
					spec, _ := issued.Session.Session.Bindings()
					record, err := session.NewSessionWithPasswordMFAAndCSRF(spec, metadata, issued.Session.Session.CSRFState())
					if returned == "oauth" {
						record, err = session.NewSessionWithOAuthMFAAndCSRF(spec, metadata, issued.Session.Session.CSRFState())
					}
					if err != nil {
						t.Fatal(err)
					}
					issued.Session.Session = record
					return mfa.RecoveryUseResult{Outcome: issued.Outcome, Session: issued.Session, CSRFToken: issued.CSRFToken, RecoveryRequired: true}, nil
				}
				h, err := newRecoveryUseHandler(c, selected == "oauth", nil)
				if err != nil {
					t.Fatal(err)
				}
				var variants []string
				if selected == "oauth" {
					variants = []string{"oauth"}
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, recoveryRequest(t, c, body, device, variants...))
				if selected == returned {
					if w.Code != 200 || w.Header().Get("Set-Cookie") == "" {
						t.Fatal("matching recovery provenance lost delivery", w.Code, w.Body.String())
					}
				} else if w.Code == 200 || w.Header().Get("Set-Cookie") != "" {
					t.Fatal("recovery completion substituted another primary's session", w.Code)
				}
			})
		}
	}
	c, _, _, _ := oauthRecoveryFixture(t)
	c.PasswordPrimary = true
	if _, err := newRecoveryUseHandler(c, true, nil); err == nil {
		t.Fatal("an OAuth recovery arm selected password provenance too")
	}
}

// The recovery route documents the OAuth arm: "oauth" in the X-MFA-Variant
// enum, required only without the original-primary arm, and a valid router.
func TestOAuthRecoveryRouteDocumentsTheVariant(t *testing.T) {
	for name, beside := range map[string]bool{"oauth only": false, "beside the original arm": true} {
		oauth, _, _, _ := oauthRecoveryFixture(t)
		features := FeatureConfig{OAuthRecoveryUse: &oauth}
		if beside {
			login, _, _, _ := oauthRecoveryFixture(t)
			features.RecoveryUse = &login
		}
		feature, err := NewFeature(features)
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, op := range ops {
			if op.Record.OperationID != "identity.mfa.recovery-use" {
				continue
			}
			var definition map[string]any
			if json.Unmarshal(op.Wire.Definition, &definition) != nil || definition == nil {
				t.Fatal("recovery wire malformed", name)
			}
			for _, value := range definition["parameters"].([]any) {
				p := value.(map[string]any)
				if p["name"] != "X-MFA-Variant" {
					continue
				}
				enum, _ := p["schema"].(map[string]any)["enum"].([]any)
				found = len(enum) == 1 && enum[0] == "oauth" && p["required"] == !beside
			}
		}
		if !found {
			t.Fatal("recovery route does not document the OAuth variant", name)
		}
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: oauth.Network, HandlerTimeout: 1e9, Document: identityhttp.DocumentConfig{Title: "OAuth recovery", Version: "1"}}, ops, nil); err != nil {
			t.Fatal("OAuth recovery wire or router invalid", name, err)
		}
	}
}
