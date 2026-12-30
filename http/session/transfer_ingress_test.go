package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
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

// transferRefusal is the exact body of a transfer refused before the native
// command ran.
func transferRefusal(code string) string {
	return `{"commitOutcome":"none","error":"` + code + `"}` + "\n"
}

// transferExchange sends a valid generate or consume request to p after edit
// changes it, and records the answer.
func transferExchange(t *testing.T, p transferPaths, generate bool, edit func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	flowToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	flowWire, err := flowToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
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
	r.Header.Set("Idempotency-Key", "transfer-ingress-request")
	if generate {
		r.Header.Set("X-CSRF-Token", p.sync)
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: p.sourceWire})
	} else {
		r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: flowWire})
	}
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	if generate {
		p.generate.ServeHTTP(w, r)
	} else {
		p.consume.ServeHTTP(w, r)
	}
	return w
}

// refuseConsume is a redemption a generate-only test must never reach.
func refuseConsume(t *testing.T) func(sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
	return func(sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
		t.Error("generation reached redemption")
		return sessionhttp.TransferConsumption{}, errors.New("unexpected redemption")
	}
}

// withBody replaces a request's JSON body.
func withBody(body string) func(*http.Request) {
	return func(r *http.Request) {
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	}
}

func TestTransferIngressRefusesEachMalformedRequestBeforeTheCommand(t *testing.T) {
	calls := 0
	p := newTransferPaths(t, func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
		calls++
		return sessionhttp.TransferGeneration{}, nil
	}, func(sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
		calls++
		return sessionhttp.TransferConsumption{}, nil
	})
	for _, tc := range []struct {
		name     string
		generate bool
		edit     func(*http.Request)
		status   int
		code     string
		allow    string
	}{
		{"foreign path", true, func(r *http.Request) { r.URL.Path = "/v1/session/transfer-other" }, http.StatusNotFound, "not_found", ""},
		{"wrong method", true, func(r *http.Request) { r.Method = http.MethodPut }, http.StatusMethodNotAllowed, "method_not_allowed", http.MethodPost},
		{"query", false, func(r *http.Request) { r.URL.RawQuery = "a=b" }, http.StatusBadRequest, "invalid_request", ""},
		{"no flow cookie", false, func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized, "transfer_denied", ""},
		{"malformed flow cookie", false, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: "not-a-token"})
		}, http.StatusBadRequest, "invalid_request", ""},
		{"generate body", true, withBody(`{"flowID":1}`), http.StatusBadRequest, "invalid_request", ""},
		{"generate without csrf", true, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusForbidden, "origin_or_csrf_denied", ""},
		{"consume with csrf", false, func(r *http.Request) { r.Header.Set("x-csrf-token", "forbidden") }, http.StatusBadRequest, "invalid_request", ""},
		{"consume body", false, withBody(`{"flowID":"a","proof":2}`), http.StatusBadRequest, "invalid_request", ""},
		{"consume proof", false, withBody(`{"flowID":"` + string(p.flow) + `","proof":"not-a-proof"}`), http.StatusBadRequest, "invalid_request", ""},
		{"flow id", true, withBody(`{"flowID":"short"}`), http.StatusBadRequest, "invalid_request", ""},
	} {
		w := transferExchange(t, p, tc.generate, tc.edit)
		if w.Code != tc.status || w.Body.String() != transferRefusal(tc.code) || w.Header().Get("Allow") != tc.allow || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("%s: status=%d allow=%q body=%s", tc.name, w.Code, w.Header().Get("Allow"), w.Body)
		}
	}
	if calls != 0 {
		t.Fatal("a malformed request reached the native command", calls)
	}
}

func TestTransferIngressRateLimitedAndFailingAdmission(t *testing.T) {
	for _, tc := range []struct {
		name        string
		backend     *rebindDebit
		status      int
		code, retry string
	}{
		{"limited", &rebindDebit{rejectAt: 1}, http.StatusTooManyRequests, "rate_limited", "2"},
		{"failing", &rebindDebit{failAt: 1}, http.StatusServiceUnavailable, "unavailable", ""},
	} {
		calls := 0
		p := newTransferPathsWith(t, func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
			calls++
			return sessionhttp.TransferGeneration{}, nil
		}, refuseConsume(t), func(c *sessionhttp.TransferOperationsConfig) {
			rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: tc.backend, Namespace: "transfer-ingress", Key: [32]byte{6}, Now: c.Now, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { rate.Close() })
			c.Rate = rate
		})
		w := transferExchange(t, p, true, nil)
		if w.Code != tc.status || w.Body.String() != transferRefusal(tc.code) || w.Header().Get("Retry-After") != tc.retry || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "diagnostic") || calls != 0 {
			t.Fatalf("%s: status=%d retry=%q body=%s", tc.name, w.Code, w.Header().Get("Retry-After"), w.Body)
		}
	}
}

// The capability is checked live when generation returns and again inside
// Transfer; one that expires in between is not delivered.
func TestTransferGenerateWithholdsACapabilityExpiringDuringTransfer(t *testing.T) {
	var p transferPaths
	armed, reads := false, 0
	var start time.Time
	p = newTransferPathsWith(t, func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
		armed = true
		return sessionhttp.TransferGeneration{Receipt: p.receipt("identity.session.transfer-generate", identity.CommitOutcomeCommitted), Proof: p.proof, ExpiresAt: start.Add(time.Minute)}, nil
	}, refuseConsume(t), func(c *sessionhttp.TransferOperationsConfig) {
		base := c.Now
		start = base()
		c.Now = func() time.Time {
			if armed {
				reads++
				if reads >= 2 {
					return start.Add(time.Minute)
				}
			}
			return base()
		}
	})
	w := transferExchange(t, p, true, nil)
	var out map[string]any
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["error"] != "unavailable" || out["commitOutcome"] != "committed" || out["proof"] != nil || out["expiresAt"] != nil || reads != 2 {
		t.Fatalf("status=%d reads=%d body=%s", w.Code, reads, w.Body)
	}
}

func TestTransferOperationsRefuseInvalidConfiguration(t *testing.T) {
	var base sessionhttp.TransferOperationsConfig
	newTransferPathsWith(t, func(sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
		return sessionhttp.TransferGeneration{}, nil
	}, func(sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
		return sessionhttp.TransferConsumption{}, nil
	}, func(c *sessionhttp.TransferOperationsConfig) { base = *c })
	_, networkErr := identityhttp.NewNetworkResolver(identityhttp.NetworkConfig{})
	for name, tc := range map[string]struct {
		edit func(*sessionhttp.TransferOperationsConfig)
		want error
	}{
		"same origins":       {func(c *sessionhttp.TransferOperationsConfig) { c.TargetOrigin = c.SourceOrigin }, identityhttp.ErrInvalidInput},
		"no rate":            {func(c *sessionhttp.TransferOperationsConfig) { c.Rate = nil }, identityhttp.ErrInvalidInput},
		"no clock":           {func(c *sessionhttp.TransferOperationsConfig) { c.Now = nil }, identityhttp.ErrInvalidInput},
		"no generate":        {func(c *sessionhttp.TransferOperationsConfig) { c.Generate = nil }, identityhttp.ErrInvalidInput},
		"no consume":         {func(c *sessionhttp.TransferOperationsConfig) { c.Consume = nil }, identityhttp.ErrInvalidInput},
		"proof limits":       {func(c *sessionhttp.TransferOperationsConfig) { c.ProofLimits = capability.Limits{MaxTokenBytes: 1} }, identityhttp.ErrInvalidInput},
		"target cookie name": {func(c *sessionhttp.TransferOperationsConfig) { c.TargetCookie = c.SourceCookie }, identityhttp.ErrInvalidInput},
		"network":            {func(c *sessionhttp.TransferOperationsConfig) { c.Network = identityhttp.NetworkConfig{} }, networkErr},
		"source origin":      {func(c *sessionhttp.TransferOperationsConfig) { c.SourceOrigin = "https://TENANT.example" }, identityhttp.ErrInvalidInput},
		"target origin":      {func(c *sessionhttp.TransferOperationsConfig) { c.TargetOrigin = "https://TARGET.example" }, identityhttp.ErrInvalidInput},
		"duration":           {func(c *sessionhttp.TransferOperationsConfig) { c.MaximumDuration = 0 }, identityhttp.ErrInvalidInput},
	} {
		c := base
		tc.edit(&c)
		ops, err := sessionhttp.NewTransferOperations(c)
		if ops != nil || err == nil || !errors.Is(err, tc.want) && err.Error() != tc.want.Error() {
			t.Fatalf("%s: ops=%d err=%v", name, len(ops), err)
		}
	}
}

// Account-set reads are cookie-only and the transferred target reads a
// bearer, so a GET profile cannot select both.
func TestTransferredGetRefusesAnAccountSetSelection(t *testing.T) {
	f := newTransferredGetFixture(t)
	f.config.AccountSet = &sessionhttp.GetAccountSetSelection{
		Origin: "https://tenant.example", Audience: accountSetBrowserScope().Audience, BootstrapKey: accountSetBootstrapKey(t),
		ReadContainer: func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			t.Error("construction read a container")
			return session.SessionSet{}, time.Time{}, errors.New("unreachable")
		},
	}
	withoutTarget := f.config
	withoutTarget.Transferred = nil
	if h, err := sessionhttp.NewGetHandler(withoutTarget); err != nil || h == nil {
		t.Fatal("the account-set selection alone is invalid", err)
	}
	if h, err := sessionhttp.NewGetHandler(f.config); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an account set was combined with a transferred bearer target", err)
	}
	if f.reads != 0 {
		t.Fatal("construction performed a read")
	}
}

// The transferred read refuses any request whose resolved origin is not its
// target, whatever routed the request to it.
func TestTransferredDecodeRefusesAnotherOrigin(t *testing.T) {
	f := newTransferredGetFixture(t)
	target := f.request()
	if err := sessionhttp.TransferredDecode(target, f.config.Network, "https://target.example"); err != nil {
		t.Fatal("the target origin was refused", err)
	}
	source := f.request()
	source.Host = "tenant.example"
	err := sessionhttp.TransferredDecode(source, f.config.Network, "https://target.example")
	if err == nil || err.Error() != "sessionhttp: misdirected_request" {
		t.Fatalf("another origin was decoded: %v", err)
	}
}
