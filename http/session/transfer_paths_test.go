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

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type transferPaths struct {
	generate, consume http.Handler
	sourceWire, sync  string
	flow              identity.PreAuthTransactionID
	command           identity.CommandID
	proof             capability.Proof
	proofWire         string
	now               func() time.Time
}

func newTransferPaths(t *testing.T, generate func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error), consume func(sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error)) transferPaths {
	t.Helper()
	return newTransferPathsWith(t, generate, consume, nil)
}

// newTransferPathsWith is newTransferPaths with edit applied to the
// operations' configuration before they are built.
func newTransferPathsWith(t *testing.T, generate func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error), consume func(sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error), edit func(*sessionhttp.TransferOperationsConfig)) transferPaths {
	t.Helper()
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
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: &transferDebit{}, Namespace: "transfer-paths", Key: [32]byte{5}, Now: f.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	targetCookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	config := sessionhttp.TransferOperationsConfig{
		Network: f.config.Network, SourceOrigin: "https://tenant.example", TargetOrigin: "https://target.example",
		SourceCookie: f.config.Cookie, TargetCookie: targetCookie, Rate: rate, Now: f.config.Now, MaximumDuration: time.Second,
		Generate: func(_ context.Context, in sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
			return generate(in)
		},
		Consume: func(_ context.Context, in sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
			return consume(in)
		},
	}
	if edit != nil {
		edit(&config)
	}
	ops, err := sessionhttp.NewTransferOperations(config)
	if err != nil || len(ops) != 2 {
		t.Fatal(err)
	}
	signer, err := capability.NewHMACSHA256Signer("synthetic", []byte(strings.Repeat("z", 32)))
	if err != nil {
		t.Fatal(err)
	}
	now := f.config.Now()
	proofWire, err := capability.Issue(context.Background(), capability.Payload{Version: 1, Issuer: "https://issuer.example", Audiences: []string{"identity"}, Subject: "user-a",
		Resource: "identity.session/transfer", Operation: "identity.session.transfer-consume", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute),
		ID: "synthetic-transfer", Tenant: "tenant-a", MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(proofWire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return transferPaths{generate: ops[0].Handler, consume: ops[1].Handler, sourceWire: f.wire, sync: sync, flow: flow, command: command, proof: proof, proofWire: proofWire, now: f.config.Now}
}

func (p transferPaths) receipt(operation string, outcome identity.CommitOutcome) identity.CommandResult {
	return identity.CommandResult{Binding: identity.CommandBinding{CommandID: p.command, TenantID: "tenant-a", OperationID: operation}, Outcome: outcome}
}

func (p transferPaths) serve(t *testing.T, generate bool, targetToken string) (int, map[string]any) {
	t.Helper()
	path, host, origin := "/v1/session/transfer-generate", "tenant.example", "https://tenant.example"
	body := `{"flowID":"` + string(p.flow) + `"}`
	if !generate {
		path, host, origin = "/v1/session/transfer-consume", "target.example", "https://target.example"
		body = `{"flowID":"` + string(p.flow) + `","proof":"` + p.proofWire + `"}`
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = host, "198.51.100.8:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "transfer-paths-request")
	if generate {
		r.Header.Set("X-CSRF-Token", p.sync)
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: p.sourceWire})
	} else {
		r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: targetToken})
	}
	w := httptest.NewRecorder()
	if generate {
		p.generate.ServeHTTP(w, r)
	} else {
		p.consume.ServeHTTP(w, r)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("transfer response lost no-store or set a cookie", w.Code)
	}
	var out map[string]any
	if json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal("transfer response is not JSON", w.Body.String())
	}
	return w.Code, out
}

// A fresh committed generation returns the one capability until its expiry;
// an elapsed capability, a foreign receipt and every uncommitted outcome
// return none, each with its exact status and code.
func TestTransferGenerateDeliversOnlyAFreshLiveCapability(t *testing.T) {
	var result sessionhttp.TransferGeneration
	var nativeErr error
	p := newTransferPaths(t, func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
		return result, nativeErr
	},
		func(sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
			t.Error("generation reached redemption")
			return sessionhttp.TransferConsumption{}, nil
		})
	expires := p.now().Add(time.Minute)
	fresh := func() sessionhttp.TransferGeneration {
		return sessionhttp.TransferGeneration{Receipt: p.receipt("identity.session.transfer-generate", identity.CommitOutcomeCommitted), Proof: p.proof, ExpiresAt: expires}
	}
	result = fresh()
	status, out := p.serve(t, true, "")
	if status != 200 || out["proof"] != p.proofWire || out["commitOutcome"] != "committed" || out["commandID"] != string(p.command) || out["expiresAt"] == nil || len(out) != 4 {
		t.Fatal("fresh generation did not deliver its capability", status, out)
	}
	for _, tc := range []struct {
		name      string
		setup     func()
		status    int
		code      string
		commit    string
		noCommand bool
	}{
		{"elapsed capability", func() { result.ExpiresAt = p.now() }, 503, "unavailable", "committed", false},
		// A receipt the transport cannot tie to this request may still
		// describe a commit: unknown, never none, and its command is not echoed.
		{"foreign operation", func() { result.Receipt.Binding.OperationID = "identity.session.transfer-consume" }, 503, "unavailable", "unknown", true},
		{"foreign tenant", func() { result.Receipt.Binding.TenantID = "tenant-b" }, 503, "unavailable", "unknown", true},
		{"bound receipt without an outcome", func() {
			result = sessionhttp.TransferGeneration{Receipt: p.receipt("identity.session.transfer-generate", identity.CommitOutcomeInvalid)}
		}, 503, "unavailable", "unknown", false},
		{"refused before any command", func() {
			result, nativeErr = sessionhttp.TransferGeneration{}, identity.ForbiddenError{}
		}, 403, "transfer_denied", "none", false},
		{"conflict", func() {
			result = sessionhttp.TransferGeneration{Receipt: p.receipt("identity.session.transfer-generate", identity.CommitOutcomeConflict)}
			nativeErr = identity.ConflictError{}
		}, 409, "conflict", "conflict", false},
		{"in progress", func() {
			result = sessionhttp.TransferGeneration{Receipt: p.receipt("identity.session.transfer-generate", identity.CommitOutcomeInProgress)}
			nativeErr = identity.InProgressError{}
		}, 409, "in_progress", "in_progress", false},
		{"unknown", func() {
			result = sessionhttp.TransferGeneration{Receipt: p.receipt("identity.session.transfer-generate", identity.CommitOutcomeUnknown)}
			nativeErr = identity.UnknownCommitError{CommandID: adminStatusCommand}
		}, 503, "unavailable", "unknown", false},
		{"denied", func() {
			result = sessionhttp.TransferGeneration{Receipt: p.receipt("identity.session.transfer-generate", identity.CommitOutcomeNotCommitted)}
			nativeErr = identity.ForbiddenError{}
		}, 403, "transfer_denied", "not_committed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, nativeErr = fresh(), nil
			tc.setup()
			status, out := p.serve(t, true, "")
			if tc.noCommand && out["commandID"] != nil {
				t.Fatal("unbound receipt echoed the owner's command", out)
			}
			if status != tc.status || out["error"] != tc.code || out["commitOutcome"] != tc.commit || out["proof"] != nil || out["expiresAt"] != nil || out["commandID"] == adminStatusCommand {
				t.Fatal("refused generation returned the wrong category or a capability", status, out)
			}
		})
	}
}

// A fresh committed redemption returns the target session token; a replay is
// metadata-only, and a denied or foreign redemption returns no token.
func TestTransferConsumeDeliversOnlyAFreshToken(t *testing.T) {
	var result sessionhttp.TransferConsumption
	var nativeErr error
	var p transferPaths
	p = newTransferPaths(t, func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
		t.Error("redemption reached generation")
		return sessionhttp.TransferGeneration{}, nil
	}, func(in sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
		if in.FlowID != p.flow || in.TenantID != "tenant-a" || in.Origin != "https://target.example" || !in.Network.IsValid() {
			t.Error("redemption lost its target scope")
		}
		return result, nativeErr
	})
	// A token reveals itself once: the handler's reveal is the delivery, so
	// the expected wire comes from a separate token parsed from it.
	minted, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	targetWire, _ := minted.Reveal()
	token := func() session.Token {
		parsed, err := session.ParseToken(targetWire)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	flowCookie, _ := session.NewToken(32)
	flowWire, _ := flowCookie.Reveal()
	committed := func() sessionhttp.TransferConsumption {
		return sessionhttp.TransferConsumption{Receipt: p.receipt("identity.session.transfer-consume", identity.CommitOutcomeCommitted), Token: token()}
	}
	result = committed()
	status, out := p.serve(t, false, flowWire)
	if status != 200 || out["token"] != targetWire || out["commitOutcome"] != "committed" || out["commandID"] != string(p.command) || len(out) != 3 {
		t.Fatal("fresh redemption did not deliver its target token", status, out)
	}
	result = sessionhttp.TransferConsumption{Receipt: committed().Receipt, Replayed: true}
	status, out = p.serve(t, false, flowWire)
	if status != 200 || out["token"] != nil || len(out) != 2 {
		t.Fatal("replayed redemption was not metadata-only", status, out)
	}
	result, nativeErr = sessionhttp.TransferConsumption{Receipt: p.receipt("identity.session.transfer-consume", identity.CommitOutcomeNotCommitted)}, session.ErrUnauthenticated
	status, out = p.serve(t, false, flowWire)
	if status != 403 || out["error"] != "transfer_denied" || out["token"] != nil {
		t.Fatal("denied redemption returned the wrong category or a token", status, out)
	}
	result, nativeErr = sessionhttp.TransferConsumption{}, nil
	status, out = p.serve(t, false, flowWire)
	if status != 503 || out["error"] != "unavailable" || out["commitOutcome"] != "none" || out["token"] != nil {
		t.Fatal("receipt-less redemption was accepted", status, out)
	}
}
