package otphttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// phoneMFAOwner returns the native owner's committed challenge-only result.
type phoneMFAOwner struct {
	phoneSigninOwner
	wire   string
	calls  int
	result otp.SigninResult
	mode   string
}

func (o *phoneMFAOwner) Signin(ctx context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
	o.attempts++
	o.result = phoneMFAResult(o.t, o.config.Now(), issuance(o.t, o.config, r), o.mode == "replayed", &o.wire)
	if o.mode == "transferred" {
		// The proof was already revealed once; a second transfer must fail.
		next, _ := o.result.Continuation.(otp.MFASigninContinuation)
		_, proof, _ := next.Bindings()
		if err := proof.Transfer(ctx, func(context.Context, []byte) error { return nil }); err != nil {
			o.t.Fatal(err)
		}
	}
	return o.result, nil
}

func (o *phoneMFAOwner) RecoverSignin(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error) {
	o.calls++
	return o.result, nil
}

func phoneMFAResult(t *testing.T, now time.Time, original otp.SigninResult, replayed bool, wire *string) otp.SigninResult {
	t.Helper()
	return phoneMFAResultAt(t, now, 2*time.Minute, original, replayed, wire)
}

// phoneMFAResultAt builds the MFA sign-in result with a continuation issued at
// issued and valid for lifetime.
func phoneMFAResultAt(t *testing.T, issued time.Time, lifetime time.Duration, original otp.SigninResult, replayed bool, wire *string) otp.SigninResult {
	t.Helper()
	now := issued
	b, err := original.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tenant := b.Attempt.TenantID
	flow, _ := identity.ParsePreAuthTransactionID("bbbbbbbbbbbbbbbbbbbbbg")
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: "AAAAAAAAAAAAAAAAAAAAAQ", PrimaryProofID: auth.ProofID(b.Attempt.CommandID), PrimaryProofDigest: [32]byte{1}, PrimaryProofExpiresAt: now.Add(lifetime + time.Minute), TenantID: tenant, SubjectID: "user", SourcePreAuthID: flow, Origin: "https://tenant.example", AllowedMethods: []string{"totp"}, PolicyVersion: 3, FactorVersion: 7, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(lifetime), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	var proof capability.Proof
	if !replayed {
		payload, err := continuation.CapabilityPayload("https://issuer.test")
		if err != nil {
			t.Fatal(err)
		}
		signer, err := capability.NewHMACSHA256Signer("test-key", []byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		*wire, err = capability.Issue(t.Context(), payload, signer, capability.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		if proof, err = capability.ParseProof(*wire, capability.DefaultLimits()); err != nil {
			t.Fatal(err)
		}
	}
	result, err := otp.NewMFASigninResult(session.IssueResult{CommandID: b.Attempt.CommandID, CommitOutcome: identity.CommitOutcomeCommitted, Replayed: replayed}, original.Recovery, continuation, proof)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPhoneSigninMFADeliversChallengeOnlyWhenSelectedAndFresh(t *testing.T) {
	for _, mode := range []string{"fresh", "unselected", "expired-at-commit"} {
		t.Run(mode, func(t *testing.T) {
			c, _, body := fixture(t)
			base := c.Now()
			owner := &phoneMFAOwner{phoneSigninOwner: phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}}
			c.Service, c.Source = owner, owner
			c.MFAContinuation = mode != "unselected"
			if mode == "expired-at-commit" {
				// The challenge is live when armed and expired at commitment.
				after := 0
				c.Now = func() time.Time {
					if owner.attempts > 0 {
						if after++; after > 1 {
							return base.Add(3 * time.Minute)
						}
					}
					return base
				}
			}
			h, err := otphttp.NewPhoneSigninHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := request(body)
			r.URL.Path = "/v1/phone/signin"
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out otphttp.SigninResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" || out.SignedIn || out.SessionID != "" {
				t.Fatal("challenge-only result delivered a session", w.Code)
			}
			if mode == "fresh" {
				if w.Code != 200 || !out.ChallengeRequired || out.ChallengeID != "AAAAAAAAAAAAAAAAAAAAAQ" || out.ChallengeMethod != "totp" || out.ChallengeExpiresAt == "" || out.CommitOutcome != "committed" || w.Header().Get("X-MFA-Token") != owner.wire {
					t.Fatal("fresh SMS-code primary did not deliver its TOTP challenge", w.Code, out)
				}
				return
			}
			if w.Code != http.StatusServiceUnavailable || out.ChallengeRequired || out.ChallengeID != "" || w.Header().Get("X-MFA-Token") != "" {
				t.Fatal("unselected or expired challenge delivered proof", mode, w.Code, out)
			}
		})
	}
	c, _, _ := fixture(t)
	c.MFAContinuation = true
	c.Service, c.Source = &phoneSigninOwner{t: t, config: c}, &phoneSigninOwner{t: t, config: c}
	if _, err := otphttp.NewSigninHandler(c); err == nil {
		t.Fatal("generic email OTP signin admitted MFA continuation")
	}
}

func TestPhoneSigninMFARecoveryReportsChallengeWithoutProof(t *testing.T) {
	c, _, body, original := recoveryFixture(t)
	var wire string
	owner := &phoneMFAOwner{result: phoneMFAResult(t, time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC), original, true, &wire)}
	c.Service = owner
	h, err := otphttp.NewPhoneSigninRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := recoveryRequest(body)
	r.URL.Path = "/v1/phone/signin/recover"
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out otphttp.SigninResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.SignedIn || !out.ChallengeRequired || out.ChallengeID != "AAAAAAAAAAAAAAAAAAAAAQ" || w.Header().Get("X-MFA-Token") != "" || len(w.Result().Cookies()) != 0 {
		t.Fatal("historical challenge disclosed proof or credentials", w.Code, out)
	}
}

func TestPhoneSigninMFAOwnsChallengeCustody(t *testing.T) {
	for _, mode := range []string{"forged-header", "replayed", "transferred"} {
		t.Run(mode, func(t *testing.T) {
			c, _, body := fixture(t)
			owner := &phoneMFAOwner{phoneSigninOwner: phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}, mode: mode}
			c.Service, c.Source, c.MFAContinuation = owner, owner, true
			forge := hook(identityhttp.MiddlewareBeforeHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				// Noncanonical spellings must not survive into the response.
				w.Header()["x-mfa-token"] = []string{"forged"}
				w.Header()["X-Mfa-Token"] = []string{"forged"}
				next.ServeHTTP(w, r)
			})
			h, err := otphttp.NewPhoneSigninHandlerWithMiddleware(c, []identityhttp.MiddlewareDescriptor{forge})
			if err != nil {
				t.Fatal(err)
			}
			r := request(body)
			r.URL.Path = "/v1/phone/signin"
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var tokens []string
			for name, values := range w.Header() {
				if strings.EqualFold(name, "X-MFA-Token") {
					tokens = append(tokens, values...)
				}
			}
			var out otphttp.SigninResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("challenge custody delivered a session", w.Code)
			}
			if mode == "forged-header" {
				if w.Code != http.StatusOK || !out.ChallengeRequired || len(tokens) != 1 || tokens[0] != owner.wire {
					t.Fatal("middleware replaced or duplicated the owned proof", w.Code, tokens)
				}
				return
			}
			if w.Code != http.StatusServiceUnavailable || out.ChallengeRequired || len(tokens) != 0 {
				t.Fatal("replayed or unrevealable challenge delivered proof", mode, w.Code, tokens)
			}
		})
	}
}

// bodyOnlyWriter drops WriteHeader, so the response commits on its first
// body write instead, after the clock has moved past the challenge.
type bodyOnlyWriter struct {
	http.ResponseWriter
	expire func()
}

func (w bodyOnlyWriter) WriteHeader(int) { w.expire() }

func TestPhoneSigninMFABodyOnlyCommitPastExpiryDeliversNoProof(t *testing.T) {
	c, _, body := fixture(t)
	base := c.Now()
	expired := false
	c.Now = func() time.Time {
		if expired {
			return base.Add(3 * time.Minute)
		}
		return base
	}
	owner := &phoneMFAOwner{phoneSigninOwner: phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}}
	c.Service, c.Source, c.MFAContinuation = owner, owner, true
	bodyOnly := hook(identityhttp.MiddlewareBeforeHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		next.ServeHTTP(bodyOnlyWriter{ResponseWriter: w, expire: func() { expired = true }}, r)
	})
	h, err := otphttp.NewPhoneSigninHandlerWithMiddleware(c, []identityhttp.MiddlewareDescriptor{bodyOnly})
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	r.URL.Path = "/v1/phone/signin"
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !expired || owner.attempts != 1 {
		t.Fatal("fixture did not reach the body-only commit")
	}
	for name := range w.Header() {
		if strings.EqualFold(name, "X-MFA-Token") {
			t.Fatal("body-only commit past expiry delivered the challenge proof")
		}
	}
	if len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("challenge-only result delivered a session")
	}
}
