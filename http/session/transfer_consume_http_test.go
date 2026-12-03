package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestTransferHTTPTargetExactHandoffAndRevealOnce(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	f.config.Network.TenantHosts = append(f.config.Network.TenantHosts, identityhttp.TenantHost{Host: "target.example", TenantID: "tenant-a"})
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	targetCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	flowCookie, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	flowCookieWire, err := flowCookie.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	backend := &transferDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "transfer-target-test", Key: [32]byte{1}, Now: f.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })

	// This local capability follows the magic-link HTTP fixture's signed-proof
	// pattern; the native callback below remains the decisive authority seam.
	signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	now := f.config.Now()
	proofWire, err := capability.Issue(context.Background(), capability.Payload{Version: 1, ID: "transfer-grant-a", Issuer: "https://issuer.test", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{"identity-service"}, Resource: "identity.session.transfer/user-a", Operation: "identity.session.transfer-consume", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"flowID": string(flow), "proof": proofWire})
	if err != nil {
		t.Fatal(err)
	}
	child, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	childWire, err := child.Reveal()
	if err != nil {
		t.Fatal(err)
	}

	const requestKey = "transfer-target-request"
	expectedKey, err := identity.NewIdempotencyKey([]byte(requestKey))
	if err != nil {
		t.Fatal(err)
	}
	keyDigest, err := expectedKey.Digest([32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	var result sessionhttp.TransferConsumption
	var nativeError error
	ops, err := sessionhttp.NewTransferOperations(sessionhttp.TransferOperationsConfig{
		Network: f.config.Network, SourceOrigin: "https://tenant.example", TargetOrigin: "https://target.example",
		SourceCookie: f.config.Cookie, TargetCookie: targetCookie, Rate: rate, Now: f.config.Now, MaximumDuration: time.Second,
		Generate: func(context.Context, sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
			t.Error("target redemption reached source generation")
			return sessionhttp.TransferGeneration{}, nil
		},
		Consume: func(ctx context.Context, in sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
			calls++
			deadline, bounded := ctx.Deadline()
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > time.Second || ctx.Err() != nil {
				t.Error("target native call did not receive a live bounded context")
			}
			gotDigest, digestErr := in.RequestKey.Digest([32]byte{9})
			if digestErr != nil || gotDigest != keyDigest || backend.calls != calls || in.TenantID != "tenant-a" || in.FlowID != flow || in.Origin != "https://target.example" || in.Network != netip.MustParseAddr("198.51.100.8") {
				t.Error("target ownership or keyed original flow changed at the native boundary")
			}
			cookieWire, cookieErr := in.Cookie.Reveal()
			if cookieErr != nil || cookieWire != flowCookieWire {
				t.Error("target flow cookie changed at the native boundary")
			}
			if err := in.Proof.Transfer(ctx, func(_ context.Context, wire []byte) error {
				if string(wire) != proofWire {
					t.Error("target proof changed at the native boundary")
				}
				return nil
			}); err != nil {
				t.Error("bounded target proof custody was unavailable")
			}
			return result, nativeError
		},
	})
	if err != nil || len(ops) != 2 {
		t.Fatal("target operation was not selectable", err)
	}

	for _, tc := range []struct {
		name, origin, outcome, code string
		status, fields              int
		replay, authorization       bool
		nativeOutcome               identity.CommitOutcome
		nativeError                 error
	}{
		{name: "first acknowledged commit", origin: "https://target.example", status: http.StatusOK, fields: 3, outcome: "committed", nativeOutcome: identity.CommitOutcomeCommitted},
		{name: "replay with erroneous token", origin: "https://target.example", status: http.StatusOK, fields: 2, outcome: "committed", nativeOutcome: identity.CommitOutcomeCommitted, replay: true},
		{name: "unknown with erroneous token", origin: "https://target.example", status: http.StatusServiceUnavailable, fields: 3, outcome: "unknown", code: "unavailable", nativeOutcome: identity.CommitOutcomeUnknown, nativeError: errors.New("private transfer diagnostic")},
		{name: "different target port", origin: "https://target.example:444", status: http.StatusForbidden, fields: 2, outcome: "none", code: "origin_denied"},
		{name: "forbidden authorization channel", origin: "https://target.example", status: http.StatusBadRequest, fields: 2, outcome: "none", code: "invalid_request", authorization: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			returnedToken, err := session.ParseToken(childWire)
			if err != nil {
				t.Fatal(err)
			}
			result = sessionhttp.TransferConsumption{Receipt: identity.CommandResult{Binding: identity.CommandBinding{CommandID: command, TenantID: "tenant-a", OperationID: "identity.session.transfer-consume"}, Outcome: tc.nativeOutcome}, Token: returnedToken, Replayed: tc.replay}
			nativeError = tc.nativeError
			beforeCalls, beforeDebits := calls, backend.calls
			r := httptest.NewRequest(http.MethodPost, "/v1/session/transfer-consume", strings.NewReader(string(body)))
			r.Host, r.RemoteAddr, r.TLS = "target.example", "198.51.100.8:1234", &tls.ConnectionState{}
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", string(requestKey))
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: flowCookieWire})
			if tc.authorization {
				r.Header.Set("Authorization", "Bearer "+f.wire)
			}
			w := httptest.NewRecorder()
			ops[1].Handler.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("wrong target outcome or credential response headers", w.Code)
			}
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out) != tc.fields || out["commitOutcome"] != tc.outcome {
				t.Fatal("target response did not match the bounded public outcome")
			}
			if tc.code != "" && out["error"] != tc.code {
				t.Fatal("target failure did not retain its safe error")
			}
			if tc.nativeOutcome == 0 {
				if calls != beforeCalls || backend.calls != beforeDebits {
					t.Fatal("rejected target ingress reached native work or admission")
				}
			} else if calls != beforeCalls+1 || backend.calls != beforeDebits+1 || out["commandID"] != string(command) {
				t.Fatal("target did not preserve the admitted native command outcome")
			}
			firstCommit := tc.nativeOutcome == identity.CommitOutcomeCommitted && !tc.replay
			if firstCommit {
				if out["token"] != childWire {
					t.Fatal("first acknowledged target commit did not deliver the exact child bearer")
				}
				if _, err := returnedToken.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
					t.Fatal("first target delivery did not consume reveal-once custody")
				}
			} else {
				if _, present := out["token"]; present || strings.Contains(w.Body.String(), childWire) || strings.Contains(w.Body.String(), proofWire) || strings.Contains(w.Body.String(), flowCookieWire) || strings.Contains(w.Body.String(), f.wire) || strings.Contains(w.Body.String(), "private transfer diagnostic") {
					t.Fatal("non-delivery target response disclosed private material")
				}
				if wire, err := returnedToken.Reveal(); err != nil || wire != childWire {
					t.Fatal("non-delivery target response consumed native bearer custody")
				}
			}
		})
	}
	if calls != 3 || backend.calls != 3 {
		t.Fatal("target ingress changed the expected native or admission count")
	}
}
