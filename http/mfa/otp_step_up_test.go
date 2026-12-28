package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
)

type otpStepUpOwner struct {
	sends, verifies, reads int
	lastSend               mfa.OtpSendRequest
	lastVerify             mfa.OtpVerifyRequest
	send                   mfa.OtpSendResult
	sendErr                error
	verify                 mfa.OtpVerifyResult
	verifyErr              error
	until                  time.Time
}

func (o *otpStepUpOwner) OtpSend(_ context.Context, r mfa.OtpSendRequest) (mfa.OtpSendResult, error) {
	o.sends++
	o.lastSend = r
	return o.send, o.sendErr
}

func (o *otpStepUpOwner) OtpVerify(_ context.Context, r mfa.OtpVerifyRequest) (mfa.OtpVerifyResult, error) {
	o.verifies++
	o.lastVerify = r
	return o.verify, o.verifyErr
}

func (o *otpStepUpOwner) OTPStepUpRateSource(_ context.Context, r mfa.OtpVerifyRequest) (time.Duration, time.Time, error) {
	o.reads++
	if r.StepUp == nil || r.Enrollment != nil {
		panic("step-up acquired another variant's custody")
	}
	return time.Minute, o.until, nil
}

func TestOTPActiveStepUpHTTPRequiresNativeComposition(t *testing.T) {
	for _, verify := range []bool{false, true} {
		if h, err := newOTPActiveStepUpHandler(OTPActiveStepUpConfig{}, verify, nil); err == nil || h != nil {
			t.Fatal("unconfigured OTP step-up acquired authority", verify)
		}
	}
	if !otpStepUpPurpose("identity.organization.delete") || otpStepUpPurpose("identity.email.change-request") || !otpStepUpPurpose("identity.organization.archive") {
		t.Fatal("OTP step-up purposes are not the closed set")
	}
}

func otpStepUpHTTPConfig(t *testing.T, owner *otpStepUpOwner, c URIConfig, clock *enableClock) OTPActiveStepUpConfig {
	t.Helper()
	verifyRate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &strictRate{}, Namespace: "otp-step-up-test", Key: [32]byte{6}, Now: clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sendRate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: &otpSendRate{}, Namespace: "otp-step-up-send-test", IdentifierKey: [32]byte{7}, Now: clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { verifyRate.Close(); sendRate.Close() })
	return OTPActiveStepUpConfig{Purposes: []auth.Purpose{"identity.mfa.factor-update", "identity.organization.archive"}, Network: c.Network, Sessions: c.Sessions, Service: owner,
		SendRate: sendRate, VerifyRate: verifyRate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}
}

func TestOTPActiveStepUpHTTPVerifyConservesProof(t *testing.T) {
	for _, mode := range []string{"fresh", "database-clock-lead", "database-clock-beyond-lead", "replay", "unknown", "in-progress", "denied", "outage", "unselected-purpose", "delete-purpose", "missing-variant", "enrollment-variant", "duplicate-variant", "foreign-fields", "idempotency-key"} {
		t.Run(mode, func(t *testing.T) {
			c, _, reader, clock, r := uriFixture(t)
			factor, _ := identity.NewCommandID()
			command, _ := identity.NewCommandID()
			send, _ := identity.NewCommandID()
			b, _ := reader.observation.Session.Bindings()
			owner := &otpStepUpOwner{until: clock.now.Add(10 * time.Second), verify: mfa.OtpVerifyResult{Outcome: identity.CommitOutcomeCommitted}}
			proof := auth.ReauthenticationProof{Proof: auth.Proof{ID: auth.ProofID(command), Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "otp", Assurance: auth.AssuranceMultiFactor, Purpose: "identity.organization.archive", Audience: "organization", IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Minute)}, SessionID: b.SessionID, SessionVersion: b.Version, Action: "identity.organization.archive"}
			switch mode {
			case "database-clock-lead":
				// The database stamps IssuedAt inside the bounded lead ahead of
				// the app clock; the committed proof is still delivered.
				proof.Proof.IssuedAt = clock.now.Add(identity.MaximumStampLead - time.Second)
			case "database-clock-beyond-lead":
				proof.Proof.IssuedAt = clock.now.Add(identity.MaximumStampLead + time.Second)
			case "replay":
				proof = auth.ReauthenticationProof{}
			case "unknown":
				owner.verify.Outcome, owner.verifyErr, proof = identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: command}, auth.ReauthenticationProof{}
			case "in-progress":
				owner.verify.Outcome, owner.verifyErr, proof = identity.CommitOutcomeInProgress, identity.InProgressError{RetryAfter: time.Second}, auth.ReauthenticationProof{}
			case "denied":
				owner.verify.Outcome, owner.verifyErr, proof = identity.CommitOutcomeNotCommitted, identity.ForbiddenError{}, auth.ReauthenticationProof{}
			case "outage":
				owner.verify.Outcome, owner.verifyErr, proof = 0, identity.UnavailableError{}, auth.ReauthenticationProof{}
			}
			if proof.Proof.ID != "" {
				var err error
				owner.verify.StepUpProof, err = mfa.NewContinuationProof(proof)
				if err != nil {
					t.Fatal(err)
				}
			}
			config := otpStepUpHTTPConfig(t, owner, c, clock)
			r.URL.Path = "/v1/mfa/otp-verify"
			r.RequestURI = r.URL.RequestURI()
			r.Header.Set("X-MFA-Variant", "step-up")
			purpose := "identity.organization.archive"
			switch mode {
			case "unselected-purpose":
				purpose = "identity.mfa.disable"
			case "delete-purpose":
				purpose = "identity.organization.delete"
			case "missing-variant":
				r.Header.Del("X-MFA-Variant")
			case "enrollment-variant":
				r.Header.Set("X-MFA-Variant", "enrollment")
			case "duplicate-variant":
				r.Header["X-MFA-Variant"] = []string{"step-up", "step-up"}
			case "idempotency-key":
				r.Header.Set("Idempotency-Key", "AAAAAAAAAAAAAAAAAAAAAA")
			}
			body := `{"commandID":"` + string(command) + `","factorID":"` + string(factor) + `","sendCommandID":"` + string(send) + `","code":"123456","purpose":"` + purpose + `"}`
			if mode == "foreign-fields" {
				body = strings.TrimSuffix(body, "}") + `,"trustDevice":true}`
			}
			r.Body = ioBody(body)
			r.ContentLength = int64(len(body))
			h, err := NewOTPActiveStepUpVerifyHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("OTP step-up issued a session")
			}
			var out map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			switch mode {
			case "fresh", "database-clock-lead":
				if w.Code != 200 || out["proofID"] != string(command) || owner.verifies != 1 || owner.lastVerify.StepUp == nil || owner.lastVerify.StepUp.SendCommandID != send || owner.lastVerify.StepUp.Purpose != "identity.organization.archive" {
					t.Fatal("fresh OTP step-up proof unavailable", w.Code, w.Body.String())
				}
			case "replay":
				if w.Code != http.StatusConflict || out["error"] != "replay" || out["proofID"] != nil {
					t.Fatal("a replayed verification redelivered its proof", w.Code, w.Body.String())
				}
			case "unknown", "in-progress":
				if w.Code != http.StatusAccepted || out["commandID"] != string(command) || out["proofID"] != nil {
					t.Fatal("an unknown or running verification was not 202 with its command", w.Code, w.Body.String())
				}
			case "denied":
				if w.Code != http.StatusForbidden || out["proofID"] != nil {
					t.Fatal("a definite refusal was not 403", w.Code, w.Body.String())
				}
			case "outage", "database-clock-beyond-lead":
				if w.Code != http.StatusServiceUnavailable || out["proofID"] != nil {
					t.Fatal("an outage was not 503", w.Code, w.Body.String())
				}
			default:
				if w.Code != 400 || owner.verifies != 0 || owner.reads != 0 {
					t.Fatal("a malformed or unselected step-up reached the native owner", mode, w.Code)
				}
			}
		})
	}
}

func TestOTPActiveStepUpHTTPSendKeepsOneChallengePerKey(t *testing.T) {
	for _, mode := range []string{"fresh", "replay", "limited", "unknown", "denied", "missing-key", "foreign-channel", "delete-purpose"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, clock, r := uriFixture(t)
			factor, _ := identity.NewCommandID()
			command, _ := identity.NewCommandID()
			owner := &otpStepUpOwner{until: clock.now.Add(10 * time.Second), send: mfa.OtpSendResult{CommandID: command, ChallengeID: string(command), Outcome: identity.CommitOutcomeCommitted, DeliveryState: delivery.StateQueued}}
			switch mode {
			case "limited":
				owner.send, owner.sendErr = mfa.OtpSendResult{CommandID: command, Outcome: identity.CommitOutcomeNotCommitted}, otp.NewSendLimitedError(7500*time.Millisecond)
			case "unknown":
				owner.send, owner.sendErr = mfa.OtpSendResult{CommandID: command, Outcome: identity.CommitOutcomeUnknown}, identity.UnknownCommitError{CommandID: command}
			case "denied":
				owner.send, owner.sendErr = mfa.OtpSendResult{}, identity.ForbiddenError{}
			}
			config := otpStepUpHTTPConfig(t, owner, c, clock)
			serve := func() (int, map[string]any, string) {
				t.Helper()
				req := r.Clone(r.Context())
				req.URL.Path = "/v1/mfa/otp-send"
				req.RequestURI = req.URL.RequestURI()
				req.Header.Set("X-MFA-Variant", "step-up")
				if mode != "missing-key" {
					req.Header.Set("Idempotency-Key", "reference-otp-step-up-key-1")
				}
				channel, purpose := "email", "identity.organization.archive"
				if mode == "foreign-channel" {
					channel = "sms"
				}
				if mode == "delete-purpose" {
					purpose = "identity.organization.delete"
				}
				body := `{"factorID":"` + string(factor) + `","channel":"` + channel + `","purpose":"` + purpose + `"}`
				req.Body = ioBody(body)
				req.ContentLength = int64(len(body))
				h, err := NewOTPActiveStepUpSendHandler(config)
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				var out map[string]any
				_ = json.Unmarshal(w.Body.Bytes(), &out)
				return w.Code, out, w.Header().Get("Retry-After")
			}
			code, out, retry := serve()
			switch mode {
			case "fresh":
				if code != 200 || out["commandID"] != string(command) || out["challengeID"] != string(command) || out["deliveryState"] != "queued" || owner.lastSend.StepUp == nil || owner.lastSend.StepUp.Purpose != "identity.organization.archive" || owner.lastSend.IdempotencyKey == (identity.IdempotencyKey{}) {
					t.Fatal("fresh OTP step-up send unavailable", code, out)
				}
			case "replay":
				// The native owner answers a same-key replay with the original
				// command and challenge and sends nothing; the arm passes the
				// same key and answers the same identifiers.
				first, err := owner.lastSend.IdempotencyKey.Digest([32]byte{9})
				if err != nil {
					t.Fatal(err)
				}
				again, repeated, _ := serve()
				second, err := owner.lastSend.IdempotencyKey.Digest([32]byte{9})
				if err != nil || code != 200 || again != 200 || repeated["commandID"] != out["commandID"] || repeated["challengeID"] != out["challengeID"] || second != first {
					t.Fatal("a same-key replay changed the command or challenge", code, again, out, repeated)
				}
			case "limited":
				if code != 429 || retry != "8" || out["error"] != "send_limited" {
					t.Fatal("a send limit was not 429 with Retry-After", code, retry, out)
				}
			case "unknown":
				if code != 202 || out["commandID"] != string(command) {
					t.Fatal("an unknown send was not 202 with its command", code, out)
				}
			case "denied":
				if code != 403 {
					t.Fatal("a definite send refusal was not 403", code, out)
				}
			default:
				if code != 400 || owner.sends != 0 {
					t.Fatal("a malformed send reached the native owner", mode, code)
				}
			}
		})
	}
}

// The step-up arms join the OTP routes as their own operations or beside
// the login arm, with a valid wire and router either way.
func TestOTPActiveStepUpHTTPFeatureRoutes(t *testing.T) {
	c, _, _, clock, _ := uriFixture(t)
	owner := &otpStepUpOwner{until: clock.now.Add(10 * time.Second)}
	config := otpStepUpHTTPConfig(t, owner, c, clock)
	send, _, _, _ := otpSendFixture(t)
	for name, features := range map[string]FeatureConfig{
		"login only":           {OTPSend: &send},
		"step-up only":         {OTPActiveStepUp: &config},
		"beside the login arm": {OTPActiveStepUp: &config, OTPSend: &send},
	} {
		feature, err := NewFeature(features)
		if err != nil {
			t.Fatal("OTP step-up feature refused", name, err)
		}
		assertVariantRefusalWire(t, feature, name, "identity.mfa.otp-send", "identity.mfa.otp-verify")
		if name == "login only" {
			continue
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal("OTP step-up operations invalid", name, err)
		}
		ids := map[string]bool{}
		for _, op := range ops {
			ids[op.Record.OperationID] = true
		}
		if !ids["identity.mfa.otp-send"] || !ids["identity.mfa.otp-verify"] && name == "step-up only" {
			t.Fatal("OTP step-up routes missing", name, ids)
		}
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "OTP step-up", Version: "1"}}, ops, nil); err != nil {
			t.Fatal("OTP step-up wire or router invalid", name, err)
		}
	}
}
