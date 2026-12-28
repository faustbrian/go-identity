package magiclinkhttp_test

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
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/session"
)

// An owner result that contradicts itself or carries an unusable credential
// is never delivered: the browser gets the committed outcome as 503 with no
// cookie, synchronizer or challenge. A replayed running command stays 409.
func TestConsumeRefusesInconsistentOwnerOutput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, magiclinkhttp.ConsumeConfig, *magiclink.ConsumeResult)
		mfa    bool
		status int
		code   string
	}{
		{"unspecified state", func(_ *testing.T, _ magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			out.State = auth.SignInStateUnspecified
		}, false, http.StatusServiceUnavailable, "unavailable"},
		{"authenticated with a challenge", func(_ *testing.T, _ magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			out.Challenge = magiclink.MFAChallengeResult{Method: "totp"}
		}, false, http.StatusServiceUnavailable, "unavailable"},
		{"zero synchronizer", func(_ *testing.T, _ magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			out.CSRFToken = session.CSRFToken{}
		}, false, http.StatusServiceUnavailable, "unavailable"},
		{"zero session token", func(_ *testing.T, _ magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			out.Session.Token = session.Token{}
		}, false, http.StatusServiceUnavailable, "unavailable"},
		{"foreign cookie path", func(_ *testing.T, _ magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			out.Session.Cookie.Path = "/foreign"
		}, false, http.StatusServiceUnavailable, "unavailable"},
		{"replayed running command", func(_ *testing.T, _ magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			out.Outcome, out.Session.CommitOutcome, out.Session.Replayed = identity.CommitOutcomeInProgress, identity.CommitOutcomeInProgress, true
			out.Session.RetryAfter = 2 * time.Second
		}, false, http.StatusConflict, "in_progress"},
		{"well-formed challenge", func(t *testing.T, c magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			*out = challengeResult(t, c, out.Session.CommandID)
		}, true, http.StatusOK, ""},
		{"malformed challenge id", func(t *testing.T, c magiclinkhttp.ConsumeConfig, out *magiclink.ConsumeResult) {
			*out = challengeResult(t, c, out.Session.CommandID)
			out.Challenge.ID = "not-a-command"
		}, true, http.StatusServiceUnavailable, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, work, raw := consumeFixture(t)
			c.MFAContinuation = tc.mfa
			work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
				out := consumingIssuance(t, c, r)
				tc.change(t, c, &out)
				return out, nil
			}
			h, err := magiclinkhttp.NewConsumeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, consumeRequest(raw))
			var out magiclinkhttp.ConsumeResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != tc.status || out.Error != tc.code || out.SignedIn || out.SessionID != "" {
				t.Fatal("owner output misclassified", w.Code, w.Body.String())
			}
			if tc.status == http.StatusOK {
				// The unmodified challenge is delivered, which proves the
				// malformed-ID row fails on the ID alone.
				if !out.ChallengeRequired || w.Header().Get("X-MFA-Token") == "" {
					t.Fatal("a well-formed challenge was not delivered", w.Body.String())
				}
				return
			}
			if out.ChallengeRequired || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("X-MFA-Token") != "" {
				t.Fatal("inconsistent owner output delivered a credential", w.Header())
			}
		})
	}
}

func challengeResult(t *testing.T, c magiclinkhttp.ConsumeConfig, command identity.CommandID) magiclink.ConsumeResult {
	t.Helper()
	now := c.Now()
	signer, _ := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	wire, err := capability.Issue(context.Background(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{"identity"}, Resource: "identity.mfa/challenge", Operation: "identity.mfa.verify", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return magiclink.ConsumeResult{Outcome: identity.CommitOutcomeCommitted, State: auth.SignInStateChallengeRequired,
		Session:   session.IssueResult{CommandID: command, CommitOutcome: identity.CommitOutcomeCommitted},
		Challenge: magiclink.MFAChallengeResult{ID: "AwMDAwMDAwMDAwMDAwMDAw", Proof: proof, Method: "totp", ExpiresAt: now.Add(time.Minute)}}
}
