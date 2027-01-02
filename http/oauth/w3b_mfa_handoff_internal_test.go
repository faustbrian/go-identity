package oauthhttp

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

const w3bMFACallback = "https://app.example/complete"

// w3bMFAChallenge is a fresh committed challenge expiring in one minute,
// its proof carrying the given audiences.
func w3bMFAChallenge(t *testing.T, now time.Time, audiences []string) oauth.SigninMFAChallenge {
	t.Helper()
	signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant", Subject: "user-a", Audiences: audiences, Resource: "mfa/continuations/AwMDAwMDAwMDAwMDAwMDAw", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	callback, err := oauth.NewValidatedCallbackURL(w3bMFACallback, []string{w3bMFACallback})
	if err != nil {
		t.Fatal(err)
	}
	return oauth.SigninMFAChallenge{SigninCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ContinuationID: "AwMDAwMDAwMDAwMDAwMDAw", Methods: []string{"totp", "recovery-code"}, ExpiresAt: now.Add(time.Minute), Proof: proof, Callback: callback}
}

// Each refused challenge clause alone denies the handoff with nothing to
// deliver; the valid fresh and replayed challenges are handed off.
func TestW3bCallbackMFAHandoffRefusesEachInvalidClause(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	big := make([]string, 16)
	for i := range big {
		big[i] = strings.Repeat(string(rune('a'+i)), 250)
	}
	for name, tc := range map[string]struct {
		edit      func(*oauth.SigninMFAChallenge)
		audiences []string
		now       func() time.Time
	}{
		"no methods":         {edit: func(c *oauth.SigninMFAChallenge) { c.Methods = nil }},
		"no continuation":    {edit: func(c *oauth.SigninMFAChallenge) { c.ContinuationID = "" }},
		"unsupported method": {edit: func(c *oauth.SigninMFAChallenge) { c.Methods = []string{"totp", "sms"} }},
		"zero clock":         {now: func() time.Time { return time.Time{} }},
		"expired":            {edit: func(c *oauth.SigninMFAChallenge) { c.ExpiresAt = now }},
		"expiry past bound": {edit: func(c *oauth.SigninMFAChallenge) {
			c.ExpiresAt = now.Add(5*time.Minute + identity.MaximumStampLead + time.Second)
		}},
		"no callback":         {edit: func(c *oauth.SigninMFAChallenge) { c.Callback = oauth.ValidatedCallbackURL{} }},
		"no proof":            {edit: func(c *oauth.SigninMFAChallenge) { c.Proof = capability.Proof{} }},
		"oversized proof":     {audiences: big},
		"sub-second lifetime": {edit: func(c *oauth.SigninMFAChallenge) { c.ExpiresAt = now.Add(500 * time.Millisecond) }},
	} {
		t.Run(name, func(t *testing.T) {
			audiences := tc.audiences
			if audiences == nil {
				audiences = []string{"identity"}
			}
			challenge := w3bMFAChallenge(t, now, audiences)
			if tc.edit != nil {
				tc.edit(&challenge)
			}
			at := clock
			if tc.now != nil {
				at = tc.now
			}
			cookies, target, current, err := callbackMFAHandoff(t.Context(), at, challenge)
			if !errors.Is(err, identityhttp.ErrUnavailable) || cookies != nil || target != "" || current != nil {
				t.Fatal("the invalid challenge was handed off", err, target)
			}
		})
	}
	cookies, target, current, err := callbackMFAHandoff(t.Context(), clock, w3bMFAChallenge(t, now, []string{"identity"}))
	if err != nil || len(cookies) != 1 || !strings.HasPrefix(cookies[0], MFAHandoffCookie+"=") || !strings.Contains(cookies[0], "Max-Age=60") || !strings.Contains(target, "status=mfa_required") || strings.Contains(target, "replayed") || !current() {
		t.Fatal("the fresh challenge was not handed off", err, cookies, target)
	}
	replayed := w3bMFAChallenge(t, now, []string{"identity"})
	replayed.Replayed, replayed.Proof = true, capability.Proof{}
	cookies, target, _, err = callbackMFAHandoff(t.Context(), clock, replayed)
	if err != nil || cookies != nil || !strings.Contains(target, "replayed=true") {
		t.Fatal("the replayed challenge was not redirected without a cookie", err, cookies, target)
	}
}
