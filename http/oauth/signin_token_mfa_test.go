package oauthhttp_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-identity/oauth"
)

func signinTokenMFAChallenge(t *testing.T, now time.Time, callback string, fresh bool) (oauth.SigninMFAChallenge, string) {
	t.Helper()
	signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant", Subject: "user-a", Audiences: []string{"identity"}, Resource: "mfa/continuations/AwMDAwMDAwMDAwMDAwMDAw", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	validated, err := oauth.NewValidatedCallbackURL(callback, []string{callback})
	if err != nil {
		t.Fatal(err)
	}
	c := oauth.SigninMFAChallenge{SigninCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ContinuationID: "AwMDAwMDAwMDAwMDAwMDAw", Methods: []string{"totp"}, ExpiresAt: now.Add(time.Minute), Callback: validated, Replayed: !fresh}
	if fresh {
		c.Proof, err = capability.ParseProof(wire, capability.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
	}
	out, err := oauth.NewSigninMFAChallenge(c, fresh)
	if err != nil {
		t.Fatal(err)
	}
	return out, wire
}

func TestSigninTokenDeliversTheMFAContinuationOnlyOnAFreshCommit(t *testing.T) {
	for _, fresh := range []bool{true, false} {
		c, callback, _, owner, r := signinTokenFixture(t)
		c.MFA = true
		challenge, wire := signinTokenMFAChallenge(t, c.Now(), callback.CallbackAllowlist[0], fresh)
		owner.result = oauth.SigninCallbackResult{MFA: &challenge}
		w := serveSigninToken(t, c, r)
		var body struct {
			Status             string
			Replayed           bool
			ChallengeID        string
			ChallengeMethods   []string
			ChallengeExpiresAt string
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Status != "mfa_required" || body.ChallengeID != "AwMDAwMDAwMDAwMDAwMDAw" || len(body.ChallengeMethods) != 1 || body.ChallengeMethods[0] != "totp" || body.ChallengeExpiresAt == "" || body.Replayed == fresh {
			t.Fatal("MFA continuation was not answered", fresh, w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
			t.Fatal("an MFA continuation issued a session", fresh)
		}
		if got := w.Header().Get("X-MFA-Token"); fresh && got != wire || !fresh && got != "" {
			t.Fatal("MFA bearer delivery is not reveal-once on the fresh commit", fresh, got != "")
		}
		if strings.Contains(w.Body.String(), wire) {
			t.Fatal("the MFA bearer leaked into the body")
		}
	}
}

func TestSigninTokenRefusesAnMFAContinuationItDidNotSelect(t *testing.T) {
	c, callback, _, owner, r := signinTokenFixture(t)
	challenge, wire := signinTokenMFAChallenge(t, c.Now(), callback.CallbackAllowlist[0], true)
	owner.result = oauth.SigninCallbackResult{MFA: &challenge}
	w := serveSigninToken(t, c, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), wire) || len(w.Result().Cookies()) != 0 {
		t.Fatal("an unselected MFA continuation was delivered", w.Code, w.Body.String())
	}
}
