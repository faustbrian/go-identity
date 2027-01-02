package emailhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
)

func TestConfirmationConstructorRefusesDependencies(t *testing.T) {
	for name, change := range map[string]func(*emailhttp.ConfirmationConfig){
		"no service":    func(c *emailhttp.ConfirmationConfig) { c.Service = nil },
		"no network":    func(c *emailhttp.ConfirmationConfig) { c.Network = identityhttp.NetworkConfig{} },
		"no body limit": func(c *emailhttp.ConfirmationConfig) { c.Network.Limits.MaximumBodyBytes = 0 },
	} {
		c, _, _ := fixture(t)
		change(&c)
		if h, err := emailhttp.NewConfirmationHandler(c); err == nil || h != nil {
			t.Errorf("%s: composed", name)
		}
	}
}

func TestConfirmationRefusesMalformedInputBeforeTheOwner(t *testing.T) {
	for name, tc := range map[string]struct {
		field, value string
		zeroClock    bool
		want         int
		code         string
	}{
		"malformed command": {field: "commandID", value: "not an id", want: 400, code: "invalid_request"},
		"plain callback":    {field: "callback", value: "http://tenant.example/finish", want: 400, code: "invalid_request"},
		"malformed token":   {field: "token", value: strings.Repeat("x", 40), want: 400, code: "invalid_request"},
		"stopped clock":     {zeroClock: true, want: 503, code: "unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			c, s, body := fixture(t)
			if tc.zeroClock {
				c.Now = func() time.Time { return time.Time{} }
			}
			if tc.field != "" {
				fields := map[string]string{}
				if err := json.Unmarshal([]byte(body), &fields); err != nil || fields == nil {
					t.Fatal("fixture body", err)
				}
				fields[tc.field] = tc.value
				wire, _ := json.Marshal(fields)
				body = string(wire)
			}
			h, err := emailhttp.NewConfirmationHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			refusedBeforeOwner(t, w, tc.want, tc.code, s.calls)
		})
	}
}

func TestConfirmationRefusesAnUncommittedVerification(t *testing.T) {
	c, s, body := fixture(t)
	s.result = func(r email.VerificationConfirmRequest) (email.VerificationConfirmResult, error) {
		return receipt(t, r, identity.CommitOutcomeNotCommitted, false, false), nil
	}
	h, err := emailhttp.NewConfirmationHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "invalid_verification") {
		t.Fatalf("an uncommitted verification was confirmed: %d %s", w.Code, w.Body.String())
	}
}

// challengeResult turns the committed sign-in into a pending TOTP challenge.
func challengeResult(f *signinFixture, r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
	out, err := f.signedIn(r)
	challenge, _ := identity.NewCommandID()
	signer, _ := capability.NewHMACSHA256Signer("challenge", []byte(strings.Repeat("c", 32)))
	wire, _ := capability.Issue(context.Background(), capability.Payload{Version: 1, ID: "challenge-grant", Issuer: "https://tenant.example", Tenant: "tenant-a", Subject: "original-user", Audiences: []string{"identity"}, Resource: "identity.mfa", Operation: "identity.mfa.verify", IssuedAt: f.now, NotBefore: f.now, ExpiresAt: f.now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	proof, _ := capability.ParseProof(wire, capability.DefaultLimits())
	out.Issuance = identityIssueCommitted(out)
	out.CSRFToken = sessionCSRFZero()
	out.Challenge = &email.VerificationMFAChallenge{ID: challenge, Method: "totp", ExpiresAt: f.now.Add(time.Minute), Proof: proof}
	return out, err
}

func TestVerificationSigninChallengeDeliveryRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mfa   bool
		spend bool
	}{
		"challenge not selected": {mfa: false},
		"challenge proof spent":  {mfa: true, spend: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSigninFixture(t)
			f.config.MFAContinuation = tc.mfa
			f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
				out, err := challengeResult(f, r)
				if tc.spend {
					_ = out.Challenge.Proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
				}
				return out, err
			}
			w := f.serve(t, f.request(t))
			committedUndelivered(t, f, w)
		})
	}
}

// A clock that panics when delivery rechecks freshness withholds the
// challenge credential rather than delivering it unchecked.
func TestVerificationSigninChallengeFreshnessPanicWithholds(t *testing.T) {
	calls := func(t *testing.T) int32 {
		f := newSigninFixture(t)
		f.config.MFAContinuation = true
		var n atomic.Int32
		now := f.now
		f.config.Confirmation.Now = func() time.Time { n.Add(1); return now }
		f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
			return challengeResult(f, r)
		}
		if w := f.serve(t, f.request(t)); w.Code != http.StatusOK || w.Result().Header.Get("X-MFA-Token") == "" {
			t.Fatalf("challenge baseline failed: %d %v", w.Code, w.Result().Header)
		}
		return n.Load()
	}(t)
	f := newSigninFixture(t)
	f.config.MFAContinuation = true
	var n atomic.Int32
	now := f.now
	f.config.Confirmation.Now = func() time.Time {
		// The last reading is deliveryFresh's single decision in the
		// WriteHeader hook (binding.go). Every earlier reading, the
		// handler's own included, succeeds.
		if n.Add(1) >= calls {
			panic("clock")
		}
		return now
	}
	f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
		return challengeResult(f, r)
	}
	committedUndelivered(t, f, f.serve(t, f.request(t)))
}

// Freshness is read once, when the status commits, and both the body and
// X-MFA-Token follow that reading. The clock turns stale from every possible
// reading on, or glitches stale at one reading only; whatever the handler
// then answers, a 200 challenge claim always carries its credential and a
// withdrawn challenge never does.
func TestVerificationSigninChallengeFreshnessIsDecidedOnce(t *testing.T) {
	readings := func(t *testing.T) int32 {
		f := newSigninFixture(t)
		f.config.MFAContinuation = true
		var n atomic.Int32
		now := f.now
		f.config.Confirmation.Now = func() time.Time { n.Add(1); return now }
		f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
			return challengeResult(f, r)
		}
		f.serve(t, f.request(t))
		return n.Load()
	}(t)
	var delivered, withdrawn int
	for cut := int32(1); cut <= readings+1; cut++ {
		for _, glitch := range []bool{false, true} {
			f := newSigninFixture(t)
			f.config.MFAContinuation = true
			var n atomic.Int32
			now := f.now
			f.config.Confirmation.Now = func() time.Time {
				k := n.Add(1)
				if k < cut || glitch && k > cut {
					return now
				}
				return time.Time{}
			}
			f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
				return challengeResult(f, r)
			}
			w := f.serve(t, f.request(t))
			out := decodeConfirmation(t, w)
			claimed := w.Code == http.StatusOK && out.Signin != nil && out.Signin.ChallengeRequired
			if token := w.Result().Header.Get("X-MFA-Token"); claimed != (token != "") {
				t.Fatalf("cut %d glitch %v split the challenge: %d token %q %s", cut, glitch, w.Code, token, w.Body.String())
			}
			if claimed {
				delivered++
				if out.Error != "" || out.CommitOutcome != "committed" || out.Signin.SignedIn || out.Signin.ChallengeID == "" {
					t.Fatalf("cut %d glitch %v delivered a malformed challenge: %s", cut, glitch, w.Body.String())
				}
			} else if out.Signin != nil && out.Signin.CommitOutcome == "committed" {
				withdrawn++
				committedUndelivered(t, f, w)
			}
		}
	}
	// The sweep crossed the decision: some cuts delivered and some withdrew.
	if delivered == 0 || withdrawn == 0 {
		t.Fatalf("sweep never crossed the decision: %d delivered, %d withdrawn", delivered, withdrawn)
	}
}
