package magiclinkhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/session"
)

// consumeCounts is what the owner and the shared rate backend observed.
type consumeCounts struct{ reads, calls, rate int }

// assertConsumeRefused pins the exact refusal: status, public code, commit
// outcome, the owner and rate calls, and no credential or challenge.
func assertConsumeRefused(t *testing.T, w *httptest.ResponseRecorder, work *consumeWork, status int, code, outcome string, want consumeCounts) {
	t.Helper()
	var out magiclinkhttp.ConsumeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("consume response is not JSON", err, w.Body.String())
	}
	if w.Code != status || out.Error != code || out.CommitOutcome != outcome {
		t.Fatalf("status=%d code=%q outcome=%q, want %d %q %q", w.Code, out.Error, out.CommitOutcome, status, code, outcome)
	}
	if got := (consumeCounts{work.reads, work.calls, work.rate.calls}); got != want {
		t.Fatalf("owner and rate calls = %+v, want %+v", got, want)
	}
	if out.SignedIn || out.SessionID != "" || out.ChallengeRequired || out.ChallengeID != "" || out.ChallengeMethod != "" || out.ChallengeExpiresAt != "" {
		t.Fatal("a refusal carried a session or challenge", w.Body.String())
	}
	for _, name := range []string{"Set-Cookie", "X-CSRF-Token", "X-MFA-Token", "Authorization", "Location"} {
		if len(w.Result().Header.Values(name)) != 0 {
			t.Fatal("a refusal committed a credential header", name, w.Result().Header)
		}
	}
	if w.Result().Header.Get("Cache-Control") != "no-store" || w.Result().Header.Get("Content-Type") != "application/json" {
		t.Fatal("a refusal lost its response protection", w.Result().Header)
	}
}

// A fresh commit whose session fails a delivery check delivers nothing: the
// committed outcome answers 503 without a cookie or synchronizer.
func TestCoverageConsumeDeliveryRefusesUndeliverableSession(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T)
		bend  func(*magiclink.ConsumeResult)
	}{
		{"remember lifetime expired", func(*testing.T) {}, nil},
		{"metadata without bindings", func(t *testing.T) { magiclinkhttp.OverrideDeliveryMetadata(t) }, func(*magiclink.ConsumeResult) {}},
		{"malformed synchronizer", func(t *testing.T) { magiclinkhttp.OverrideRevealedCSRF(t, "malformed") }, func(*magiclink.ConsumeResult) {}},
		{"malformed session wire", func(t *testing.T) { magiclinkhttp.OverrideRevealedWire(t, "malformed") }, func(*magiclink.ConsumeResult) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			c, work, raw := consumeFixture(t)
			work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
				if tc.bend == nil {
					return expiredRememberIssuance(t, c, r), nil
				}
				out := consumingIssuance(t, c, r)
				tc.bend(&out)
				return out, nil
			}
			h, err := magiclinkhttp.NewConsumeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, consumeRequest(raw))
			assertConsumeRefused(t, w, work, http.StatusServiceUnavailable, "unavailable", "committed", consumeCounts{1, 1, 2})
		})
	}
}

// A clock that fails when delivery freshness is rechecked at commit demotes
// the delivery, for a session and a challenge alike.
func TestCoverageConsumeClockPanicAtCommitDeliversNothing(t *testing.T) {
	for _, mfa := range []bool{false, true} {
		t.Run(fmt.Sprintf("mfa=%t", mfa), func(t *testing.T) {
			c, work, raw := consumeFixture(t)
			now := c.Now()
			armed, calls := false, 0
			c.Now = func() time.Time {
				if armed {
					calls++
					if calls == 2 {
						panic("clock failed at commit")
					}
				}
				return now
			}
			c.MFAContinuation = mfa
			work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
				out := consumingIssuance(t, c, r)
				if mfa {
					out = challengeResult(t, c, r.CommandID)
				}
				armed = true
				return out, nil
			}
			h, err := magiclinkhttp.NewConsumeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, consumeRequest(raw))
			if calls != 2 {
				t.Fatal("the commit did not recheck the clock", calls)
			}
			assertConsumeRefused(t, w, work, http.StatusServiceUnavailable, "unavailable", "committed", consumeCounts{1, 1, 2})
		})
	}
}

// A challenge proof past the 4096-byte header bound is never delivered.
func TestCoverageConsumeOversizedChallengeProofDeliversNothing(t *testing.T) {
	c, work, raw := consumeFixture(t)
	c.MFAContinuation = true
	now := c.Now()
	caveats := make(map[string]string, 16)
	for i := range 16 {
		caveats[fmt.Sprintf("k%02d", i)] = strings.Repeat("x", 300)
	}
	signer, _ := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	wire, err := capability.Issue(context.Background(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{"identity"}, Resource: "identity.mfa/challenge", Operation: "identity.mfa.verify", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1, Caveats: caveats}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) <= 4096 {
		t.Fatal("the proof does not exceed the bound", len(wire))
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
		out := challengeResult(t, c, r.CommandID)
		out.Challenge.Proof = proof
		return out, nil
	}
	h, err := magiclinkhttp.NewConsumeHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, consumeRequest(raw))
	assertConsumeRefused(t, w, work, http.StatusServiceUnavailable, "unavailable", "committed", consumeCounts{1, 1, 2})
}

// A trusted origin that is not canonical, or catalogs that do not compile,
// refuse construction.
func TestCoverageConsumeRefusesInvalidConfiguration(t *testing.T) {
	for name, bend := range map[string]func(*magiclinkhttp.ConsumeConfig){
		"noncanonical origin": func(c *magiclinkhttp.ConsumeConfig) { c.Origin = "https://TENANT.example" },
		"no catalogs": func(c *magiclinkhttp.ConsumeConfig) {
			c.Localization = &magiclinkhttp.ConsumeLocalizationConfig{DefaultLocale: "en"}
		},
	} {
		c, work, _ := consumeFixture(t)
		bend(&c)
		h, err := magiclinkhttp.NewConsumeHandler(c)
		if h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) || work.reads != 0 || work.calls != 0 {
			t.Fatal("invalid consume configuration constructed", name, err)
		}
	}
}

// expiredRememberIssuance is a fresh commit of a session issued two hours
// ago, past its one-hour absolute lifetime, whose magic-link admission is
// still valid.
func expiredRememberIssuance(t *testing.T, c magiclinkhttp.ConsumeConfig, r magiclink.ConsumeRequest) magiclink.ConsumeResult {
	t.Helper()
	out := consumingIssuance(t, c, r)
	issued := c.Now().Add(-2 * time.Hour)
	spec, err := out.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	meta, err := out.Session.Session.MagicLinkAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := out.Session.Session.CSRFState().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.IssuedAt, spec.LastActivityAt = issued, issued
	meta.AuthenticatedAt = issued
	metadata, err := session.NewMagicLinkAuthentication(meta)
	if err != nil {
		t.Fatal(err)
	}
	state, err := session.NewCSRFState(csrf)
	if err != nil {
		t.Fatal(err)
	}
	out.Session.Session, err = session.NewSessionWithMagicLinkAndCSRF(spec, metadata, state)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A composed native consume the native bound refuses fails before the source
// or owner runs. The constructor refuses such an actor, so only the seam
// reaches it.
func TestCoverageConsumeNativeRefusalStopsBeforeOwner(t *testing.T) {
	magiclinkhttp.OverrideNativeConsumeActor(t, identity.ActorID(strings.Repeat("a", 129)))
	c, work, raw := consumeFixture(t)
	h, err := magiclinkhttp.NewConsumeHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, consumeRequest(raw))
	assertConsumeRefused(t, w, work, http.StatusBadRequest, "invalid_request", "none", consumeCounts{0, 0, 1})
}
