package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
)

type stepUpOwner struct{ confirmationOwner }

func (o *stepUpOwner) ActiveStepUpRateSource(ctx context.Context, r mfa.TotpVerifyRequest) (time.Duration, time.Time, error) {
	if r.StepUp == nil || r.Enrollment != nil {
		panic("step-up acquired another variant's custody")
	}
	return o.EnrollmentConfirmationRateSource(ctx, r)
}

func TestActiveStepUpHTTPRequiresNativeComposition(t *testing.T) {
	if h, err := NewActiveStepUpHandler(ActiveStepUpConfig{}); err == nil || h != nil {
		t.Fatal("unconfigured step-up acquired authority")
	}
}

func TestActiveStepUpHTTPConservesProofAndAuthenticatedVariant(t *testing.T) {
	for _, mode := range []string{"fresh", "management", "email-change", "unselected-email", "unselected-purpose", "null-purpose", "replay", "unknown", "expired", "foreign-proof", "missing-variant", "enrollment-variant", "duplicate-variant", "foreign-fields"} {
		t.Run(mode, func(t *testing.T) {
			c, _, reader, clock, r := uriFixture(t)
			factor, _ := identity.NewCommandID()
			command, _ := identity.NewCommandID()
			b, _ := reader.observation.Session.Bindings()
			proof := auth.ReauthenticationProof{Proof: auth.Proof{ID: auth.ProofID(command), Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "totp", Assurance: auth.AssuranceMultiFactor, Purpose: "identity.mfa.recovery-regenerate", Audience: "regeneration", IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Minute)}, SessionID: b.SessionID, SessionVersion: b.Version, Action: "identity.mfa.recovery-regenerate"}
			owner := &stepUpOwner{confirmationOwner: confirmationOwner{until: clock.now.Add(10 * time.Second), result: mfa.TotpVerifyResult{Outcome: identity.CommitOutcomeCommitted}}}
			switch mode {
			case "management":
				proof.Proof.Purpose = "identity.mfa.factor-update"
				proof.Action = "identity.mfa.factor-update"
			case "email-change":
				proof.Proof.Purpose = "identity.email.change-request"
				proof.Action = "identity.email.change-request"
			case "replay":
				proof = auth.ReauthenticationProof{}
			case "unknown":
				owner.result.Outcome = identity.CommitOutcomeUnknown
			case "expired":
				owner.after = func() { clock.now = owner.until }
			case "foreign-proof":
				proof.SessionID = "another-session"
			}
			if proof.Proof.ID != "" {
				var err error
				owner.result.StepUpProof, err = mfa.NewContinuationProof(proof)
				if err != nil {
					t.Fatal(err)
				}
			}
			rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &strictRate{}, Namespace: "step-up-test", Key: [32]byte{3}, Now: clock.Now, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { rate.Close() })
			config := ActiveStepUpConfig{Network: c.Network, Sessions: c.Sessions, Service: owner, Rate: rate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}
			if mode == "management" {
				config.Purposes = []auth.Purpose{"identity.mfa.recovery-regenerate", "identity.mfa.factor-update"}
			}
			if mode == "email-change" {
				config.Purposes = []auth.Purpose{"identity.email.change-request"}
			}
			r.URL.Path = "/v1/mfa/totp-verify"
			r.RequestURI = r.URL.RequestURI()
			r.Header.Set("X-MFA-Variant", "step-up")
			body := `{"commandID":"` + string(command) + `","factorID":"` + string(factor) + `","code":"123456"}`
			switch mode {
			case "email-change", "unselected-email":
				body = strings.TrimSuffix(body, "}") + `,"purpose":"identity.email.change-request"}`
			case "management", "unselected-purpose":
				body = strings.TrimSuffix(body, "}") + `,"purpose":"identity.mfa.factor-update"}`
			case "null-purpose":
				body = strings.TrimSuffix(body, "}") + `,"purpose":null}`
			case "missing-variant":
				r.Header.Del("X-MFA-Variant")
			case "enrollment-variant":
				r.Header.Set("X-MFA-Variant", "enrollment")
			case "duplicate-variant":
				r.Header["X-MFA-Variant"] = []string{"step-up", "step-up"}
			case "foreign-fields":
				body = strings.TrimSuffix(body, "}") + `,"trustDevice":true}`
			}
			r.Body = ioBody(body)
			r.ContentLength = int64(len(body))
			h, err := NewActiveStepUpHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			w.Header().Set("Set-Cookie", "injected")
			h.ServeHTTP(w, r)
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("step-up issued a session or cacheable output")
			}
			if mode == "fresh" || mode == "management" || mode == "email-change" {
				if w.Code != 200 || owner.calls != 1 || owner.last.StepUp == nil || !strings.Contains(w.Body.String(), `"proofID":"`+string(command)+`"`) {
					t.Fatal("fresh authenticated factor proof unavailable", w.Code)
				}
				if mode == "management" && owner.last.StepUp.Purpose != "identity.mfa.factor-update" {
					t.Fatal("selected purpose changed at native boundary")
				}
				if mode == "email-change" && owner.last.StepUp.Purpose != "identity.email.change-request" {
					t.Fatal("selected email purpose changed at native boundary")
				}
				feature, err := NewFeature(FeatureConfig{ActiveStepUp: &config})
				if err != nil {
					t.Fatal("selected step-up required unrelated login", err)
				}
				ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
				if err != nil || len(ops) != 1 {
					t.Fatal("step-up duplicated shared verify route", err)
				}
				if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Step-up", Version: "1"}}, ops, nil); err != nil {
					t.Fatal("step-up wire/router invalid", err)
				}
			} else if w.Code == 200 || strings.Contains(w.Body.String(), `"proofID"`) {
				t.Fatal("invalid/replayed result disclosed proof", mode, w.Code)
			}
			if strings.Contains(mode, "variant") || mode == "foreign-fields" || mode == "unselected-purpose" || mode == "unselected-email" || mode == "null-purpose" {
				if owner.calls != 0 || owner.reads != 0 {
					t.Fatal("another variant acquired active-factor custody")
				}
			}
		})
	}
}

func TestActiveStepUpHTTPExplicitTrustedDevicePurpose(t *testing.T) {
	const purpose auth.Purpose = "identity.mfa.trusted-device-revoke"
	for _, mode := range []string{"selected", "all-five", "default", "omitted", "unsupported", "foreign-proof-purpose", "foreign-proof-id", "query", "csrf"} {
		t.Run(mode, func(t *testing.T) {
			c, _, reader, clock, r := uriFixture(t)
			command, _ := identity.NewCommandID()
			factor, _ := identity.NewCommandID()
			b, _ := reader.observation.Session.Bindings()
			proof := auth.ReauthenticationProof{Proof: auth.Proof{ID: auth.ProofID(command), Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "totp", Assurance: auth.AssuranceMultiFactor, Purpose: purpose, Audience: "management", IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Minute)}, SessionID: b.SessionID, SessionVersion: b.Version, Action: string(purpose)}
			owner := &stepUpOwner{confirmationOwner: confirmationOwner{until: clock.now.Add(10 * time.Second), result: mfa.TotpVerifyResult{Outcome: identity.CommitOutcomeCommitted}}}
			if mode == "foreign-proof-purpose" {
				proof.Proof.Purpose, proof.Action = "identity.mfa.recovery-regenerate", "identity.mfa.recovery-regenerate"
			}
			if mode == "foreign-proof-id" {
				other, _ := identity.NewCommandID()
				proof.Proof.ID = auth.ProofID(other)
			}
			var err error
			owner.result.StepUpProof, err = mfa.NewContinuationProof(proof)
			if err != nil {
				t.Fatal(err)
			}
			rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &strictRate{}, Namespace: "device-revoke-step-up-test", Key: [32]byte{3}, Now: clock.Now, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { rate.Close() })
			config := ActiveStepUpConfig{Purposes: []auth.Purpose{purpose}, Network: c.Network, Sessions: c.Sessions, Service: owner, Rate: rate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}
			if mode == "default" {
				config.Purposes = nil
			}
			if mode == "all-five" {
				config.Purposes = []auth.Purpose{"identity.mfa.recovery-regenerate", "identity.mfa.factor-update", "identity.mfa.disable", "identity.email.change-request", purpose}
			}
			r.URL.Path = "/v1/mfa/totp-verify"
			r.Header.Set("X-MFA-Variant", "step-up")
			body := `{"commandID":"` + string(command) + `","factorID":"` + string(factor) + `","code":"123456"`
			if mode != "omitted" {
				selected := string(purpose)
				if mode == "unsupported" {
					selected += ".extra"
				}
				body += `,"purpose":"` + selected + `"`
			}
			body += `}`
			if mode == "query" {
				r.URL.RawQuery = "purpose=identity.mfa.recovery-regenerate"
			}
			if mode == "csrf" {
				r.Header.Del("X-CSRF-Token")
			}
			r.RequestURI = r.URL.RequestURI()
			r.Body, r.ContentLength = ioBody(body), int64(len(body))
			feature, err := NewFeature(FeatureConfig{ActiveStepUp: &config})
			if err != nil {
				t.Fatal("exact native step-up purpose selection rejected", err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(ops) != 1 {
				t.Fatal("selected step-up route unavailable", err)
			}
			router, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Selected management", Version: "1"}}, ops, nil)
			if err != nil {
				t.Fatal("selected purpose wire/router invalid", err)
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if mode == "selected" || mode == "all-five" {
				if w.Code != http.StatusOK || owner.calls != 1 || owner.last.StepUp == nil || owner.last.StepUp.Purpose != purpose || owner.last.CommandID != command || !strings.Contains(w.Body.String(), `"proofID":"`+string(command)+`"`) {
					t.Fatal("selected action lost original native proof or command", w.Code)
				}
			} else {
				if w.Code == http.StatusOK || strings.Contains(w.Body.String(), `"proofID"`) {
					t.Fatal("unselected or mismatched proof disclosed", mode, w.Code)
				}
				if !strings.HasPrefix(mode, "foreign-proof-") && (owner.reads != 0 || owner.calls != 0) {
					t.Fatal("unsupported purpose/custody reached native owner", mode)
				}
			}
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("step-up disclosed a session or cacheable data")
			}

			var wire map[string]any
			if json.Unmarshal(ops[0].Wire.Definition, &wire) != nil {
				t.Fatal("invalid selected step-up wire")
			}
			schema := wire["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			advertised := schema["properties"].(map[string]any)["purpose"].(map[string]any)["enum"].([]any)
			required := schema["required"].([]any)
			switch mode {
			case "default":
				if !slices.Equal(advertised, []any{"identity.mfa.recovery-regenerate"}) || slices.Contains(required, any("purpose")) {
					t.Fatal("new purpose changed default wire")
				}
			case "all-five":
				if len(advertised) != 5 || !slices.Contains(advertised, any(string(purpose))) || slices.Contains(required, any("purpose")) {
					t.Fatal("all selected purposes or regeneration omission lost")
				}
			default:
				if !slices.Equal(advertised, []any{string(purpose)}) || !slices.Contains(required, any("purpose")) {
					t.Fatal("wire broadened or defaulted explicit purpose")
				}
			}
		})
	}
}

func TestActiveStepUpHTTPRetainsClosedPurposeSelectionBounds(t *testing.T) {
	for _, purposes := range [][]auth.Purpose{
		{"identity.mfa.trusted-device-revoke", "identity.mfa.trusted-device-revoke"},
		{"identity.mfa.trusted-device-revoke.extra"},
		{"identity.mfa.recovery-regenerate", "identity.mfa.factor-update", "identity.mfa.disable", "identity.email.change-request", "identity.mfa.trusted-device-revoke", "identity.password.change"},
	} {
		c, _, _, clock, _ := uriFixture(t)
		owner := &stepUpOwner{confirmationOwner: confirmationOwner{until: clock.now.Add(10 * time.Second)}}
		rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &strictRate{}, Namespace: "step-up-purpose-bounds", Key: [32]byte{3}, Now: clock.Now, MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rate.Close() })
		config := ActiveStepUpConfig{Purposes: purposes, Network: c.Network, Sessions: c.Sessions, Service: owner, Rate: rate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}
		if h, err := NewActiveStepUpHandler(config); err == nil || h != nil {
			t.Fatal("unsupported/duplicate/oversized purpose policy acquired authority")
		}
	}
}
