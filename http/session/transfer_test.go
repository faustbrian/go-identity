package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type transferDebit struct {
	ratelimit.StrictBackend
	calls int
}

type targetObservation func(context.Context, session.TransferredSessionLookup) (session.TransferredSessionObservation, error)

func (f targetObservation) ObserveTransferredSession(ctx context.Context, lookup session.TransferredSessionLookup) (session.TransferredSessionObservation, error) {
	return f(ctx, lookup)
}

func TestTransferTargetGetNeverFallsBackToOrdinarySession(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	f.config.Network.TenantHosts = append(f.config.Network.TenantHosts, identityhttp.TenantHost{Host: "target.example", TenantID: "tenant-a"})
	target, err := session.NewSessionTransferTarget("https://target.example", "identity-service", session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	var targetReads int
	selected, err := session.NewTransferredSessionService(f.config.Sessions, target, targetObservation(func(context.Context, session.TransferredSessionLookup) (session.TransferredSessionObservation, error) {
		targetReads++
		return session.TransferredSessionObservation{}, session.ErrUnauthenticated
	}))
	if err != nil {
		t.Fatal(err)
	}
	f.config.Transferred = &sessionhttp.TransferredGetSelection{Origin: "https://target.example", Sessions: selected}
	h, err := sessionhttp.NewGetHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []struct {
		host               string
		bearer, wantActive bool
	}{{"target.example", false, false}, {"target.example", true, false}, {"tenant.example", false, true}} {
		r := request(f, true)
		r.Host = in.host
		if in.bearer {
			r.Header.Set("Authorization", "Bearer "+f.wire)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out sessionhttp.GetResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Authenticated != in.wantActive || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("target resolved a credential through the wrong reader", in.host, w.Code)
		}
	}
	if targetReads != 1 || f.calls.Load() != 1 {
		t.Fatal("reader invoked without the selected origin and credential channel")
	}
}

func (*transferDebit) Name() string { return "transfer-http-test" }

func (b *transferDebit) AdmitAtomicStrict(_ context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	b.calls++
	out := ratelimit.AtomicBatchDecision{CommandID: r.CommandID, Allowed: true}
	for _, debit := range r.Requests {
		out.Decisions = append(out.Decisions, ratelimit.Decision{Allowed: true, Remaining: debit.Policy.Limit() - debit.Cost, Limit: debit.Policy.Limit(), Reset: debit.Now.Add(debit.Policy.Period()), Reason: ratelimit.ReasonAllowed})
	}
	return out, nil
}

func TestTransferHTTPSourceRetryAndOriginBoundAdmission(t *testing.T) {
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
	csrf, _ := session.NewCSRFToken()
	sync, _ := csrf.Reveal()
	backend := &transferDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "transfer-test", Key: [32]byte{1}, Now: f.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	targetCookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	var calls int
	ops, err := sessionhttp.NewTransferOperations(sessionhttp.TransferOperationsConfig{
		Network: f.config.Network, SourceOrigin: "https://tenant.example", TargetOrigin: "https://target.example",
		SourceCookie: f.config.Cookie, TargetCookie: targetCookie, Rate: rate, Now: f.config.Now, MaximumDuration: time.Second,
		Generate: func(ctx context.Context, in sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
			calls++
			if _, ok := ctx.Deadline(); !ok || in.FlowID != flow || in.Source.TenantID != "tenant-a" || in.Source.Credential.Kind() != session.CredentialCookie || in.Origin != "https://tenant.example" || !in.Network.IsValid() {
				t.Error("source ownership or deadline was not passed to native generation")
			}
			return sessionhttp.TransferGeneration{Receipt: identity.CommandResult{Binding: identity.CommandBinding{CommandID: command, TenantID: in.Source.TenantID, OperationID: "identity.session.transfer-generate"}, Outcome: identity.CommitOutcomeCommitted}, Replayed: true}, nil
		},
		Consume: func(context.Context, sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
			t.Error("redemption called by a source request")
			return sessionhttp.TransferConsumption{}, nil
		},
	})
	if err != nil || len(ops) != 2 {
		t.Fatal("transfer operations must be explicitly selectable", err)
	}
	for _, tc := range []struct {
		name, host, origin string
		key                bool
		status             int
	}{
		{"retry", "tenant.example", "https://tenant.example", true, 200},
		{"missing key", "tenant.example", "https://tenant.example", false, 400},
		{"wrong origin", "tenant.example", "https://target.example", true, 403},
		{"wrong host", "target.example", "https://tenant.example", true, 421},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/v1/session/transfer-generate", strings.NewReader(`{"flowID":"`+string(flow)+`"}`))
			r.Host, r.RemoteAddr, r.TLS = tc.host, "198.51.100.8:1234", &tls.ConnectionState{}
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", sync)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.wire})
			if tc.key {
				r.Header.Set("Idempotency-Key", "transfer-test-request")
			}
			w := httptest.NewRecorder()
			ops[0].Handler.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("wrong admission result or credential response headers", w.Code)
			}
			if tc.status == 200 {
				var out map[string]any
				if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 2 || out["commitOutcome"] != "committed" || out["commandID"] != string(command) {
					t.Fatal("committed retry was not metadata-only")
				}
			}
		})
	}
	if calls != 1 || backend.calls != 1 {
		t.Fatal("rejected ingress reached an owner or consumed admission budget")
	}
}
