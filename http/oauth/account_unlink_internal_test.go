package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

const accountUnlinkTestProof = "unlink-proof-abcdefghijklmn"

type accountUnlinkTestService struct {
	calls  int
	result identity.AccountUnlinkResult
	err    error
	last   AccountUnlinkInput
}

func (s *accountUnlinkTestService) UnlinkAccount(_ context.Context, in AccountUnlinkInput) (identity.AccountUnlinkResult, error) {
	s.calls++
	s.last = in
	return s.result, s.err
}

type accountUnlinkTestProofs struct {
	calls  int
	record auth.SignedReauthenticationRecord
	err    error
}

func (p *accountUnlinkTestProofs) Reauthentication(context.Context, auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	p.calls++
	return p.record, p.err
}

// accountUnlinkTestRate is an atomic strict backend double that admits,
// rejects with a retry hint, or reports an unknown outcome.
type accountUnlinkTestRate struct {
	ratelimit.StrictBackend
	calls          int
	reject, failed bool
}

func (*accountUnlinkTestRate) Name() string { return "unlink-test" }
func (b *accountUnlinkTestRate) AdmitAtomicStrict(_ context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	b.calls++
	if b.failed {
		return ratelimit.AtomicBatchDecision{}, ratelimit.UnknownOutcome(nil)
	}
	out := ratelimit.AtomicBatchDecision{CommandID: r.CommandID, Allowed: !b.reject, Decisions: make([]ratelimit.Decision, len(r.Requests))}
	for i, item := range r.Requests {
		out.Decisions[i] = ratelimit.Decision{Allowed: !b.reject, Remaining: item.Policy.Limit() - item.Cost, Limit: item.Policy.Limit(), Reset: item.Now.Add(item.Policy.Period()), Reason: ratelimit.ReasonAllowed}
		if b.reject {
			out.Decisions[i].Remaining, out.Decisions[i].Reason, out.Decisions[i].RetryAfter = 0, ratelimit.ReasonLimited, 1500*time.Millisecond
		}
	}
	if b.reject {
		return out, ratelimit.ErrRejected
	}
	return out, nil
}

type accountUnlinkTestFixture struct {
	config     AccountUnlinkConfig
	local      *accountUnlinkTestService
	revocation *accountUnlinkTestService
	proofs     *accountUnlinkTestProofs
	rate       *accountUnlinkTestRate
	reader     *providerAccessTokenTestReader
	session    session.Session
}

// accountUnlinkFixture extends the access-token session with synchronizer
// state for the request's CSRF token under key version 1.
func accountUnlinkFixture(t *testing.T) *accountUnlinkTestFixture {
	t.Helper()
	f := providerAccessTokenHandlerFixture(t)
	spec, err := f.reader.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, []byte(strings.Repeat("c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseCSRFToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	state, err := token.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithCSRF(spec, state)
	if err != nil {
		t.Fatal(err)
	}
	f.reader.observation.Session = record
	backend := &accountUnlinkTestRate{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "unlink-test", Key: [32]byte{1}, Now: f.clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	local := &accountUnlinkTestService{result: identity.AccountUnlinkResult{CommitOutcome: identity.CommitOutcomeCommitted, Version: 2, ProviderOutcome: identity.ProviderRevocationNotRequested}}
	revocation := &accountUnlinkTestService{result: identity.AccountUnlinkResult{CommitOutcome: identity.CommitOutcomeCommitted, Version: 2, ProviderOutcome: identity.ProviderRevocationPending}}
	proofs := &accountUnlinkTestProofs{record: auth.SignedReauthenticationRecord{Proof: auth.ReauthenticationProof{Proof: auth.Proof{ID: accountUnlinkTestProof, Tenant: "tenant-a", Subject: "user-a"}, Action: accountUnlinkOperation}}}
	return &accountUnlinkTestFixture{
		config: AccountUnlinkConfig{Network: f.config.Network, Service: local, Revocation: revocation, Sessions: f.config.Sessions, Proofs: proofs, Rate: rate, Cookie: f.config.Cookie, CSRFKeys: []session.CSRFKey{key}, Origin: "https://app.example", PolicyRevision: 7, Now: f.clock.Now, MaximumDuration: time.Second},
		local:  local, revocation: revocation, proofs: proofs, rate: backend, reader: f.reader, session: record,
	}
}

func accountUnlinkBody(revoke bool) string {
	flag := "false"
	if revoke {
		flag = "true"
	}
	return `{"accountID":"account-a","expectedVersion":1,"proofID":"` + accountUnlinkTestProof + `","revokeProvider":` + flag + `}`
}

func accountUnlinkRequest(body string, mutate func(*http.Request)) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://app.example/v1/account/unlink", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	r.Header.Set("Idempotency-Key", "unlink-key")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	if mutate != nil {
		mutate(r)
	}
	return r
}

func serveAccountUnlinkFeature(t *testing.T, c AccountUnlinkConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	feature, err := NewAccountUnlinkFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != accountUnlinkOperation || ops[0].Wire == nil {
		t.Fatal("the unlink feature lost its operation or wire")
	}
	w := httptest.NewRecorder()
	ops[0].Handler.ServeHTTP(w, r)
	return w
}

func unlinkBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the answer was not no-store JSON", w.Body.String())
	}
	return body
}

// A local unlink and a provider-revoking unlink each go to their own owner
// with the session-derived scope and the matched primary proof.
func TestAccountUnlinkRoutesToTheSelectedOwner(t *testing.T) {
	f := accountUnlinkFixture(t)
	w := serveAccountUnlinkFeature(t, f.config, accountUnlinkRequest(accountUnlinkBody(false), nil))
	if body := unlinkBody(t, w); w.Code != http.StatusOK || body["localOutcome"] != "unlinked" || body["providerOutcome"] != "not_requested" || body["version"] != float64(2) {
		t.Fatal("the local unlink was not answered", w.Code, w.Body.String())
	}
	got := f.local.last
	if f.local.calls != 1 || f.revocation.calls != 0 || got.TenantID != "tenant-a" || got.UserID != "user-a" || got.AccountID != "account-a" || got.ExpectedVersion != 1 || got.Primary.Proof.ID != accountUnlinkTestProof || got.ActorScope.PolicyRevision != 7 || got.Network != "192.0.2.1" {
		t.Fatal("the local unlink lost its scope", got)
	}
	f = accountUnlinkFixture(t)
	w = serveAccountUnlinkFeature(t, f.config, accountUnlinkRequest(accountUnlinkBody(true), nil))
	if body := unlinkBody(t, w); w.Code != http.StatusOK || body["providerOutcome"] != "pending" || f.revocation.calls != 1 || f.local.calls != 0 {
		t.Fatal("the revoking unlink did not use the revocation owner", w.Code, w.Body.String())
	}
}

// Malformed, unauthenticated or unsynchronized requests are refused before
// the proof or unlink owners.
func TestAccountUnlinkRefusesBeforeTheOwners(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"get", accountUnlinkBody(false), func(r *http.Request) { r.Method = http.MethodGet }, 400},
		{"foreign host", accountUnlinkBody(false), func(r *http.Request) { r.Host = "other.example" }, 403},
		{"no idempotency key", accountUnlinkBody(false), func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"authorization header", accountUnlinkBody(false), func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) }, 400},
		{"duplicate cookie", accountUnlinkBody(false), func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		}, 400},
		{"no cookie", accountUnlinkBody(false), func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"no csrf", accountUnlinkBody(false), func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"wrong csrf", accountUnlinkBody(false), func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("B", 42)+"A") }, 403},
		{"three members", `{"accountID":"account-a","expectedVersion":1,"proofID":"` + accountUnlinkTestProof + `"}`, nil, 400},
		{"revoke not boolean", strings.Replace(accountUnlinkBody(false), "false", `"no"`, 1), nil, 400},
		{"zero version", strings.Replace(accountUnlinkBody(false), `"expectedVersion":1`, `"expectedVersion":0`, 1), nil, 400},
		{"short proof", strings.Replace(accountUnlinkBody(false), accountUnlinkTestProof, "short", 1), nil, 400},
		{"spaced proof", strings.Replace(accountUnlinkBody(false), accountUnlinkTestProof, "unlink proof abcdefghijklmn", 1), nil, 400},
		{"bad account", strings.Replace(accountUnlinkBody(false), "account-a", "a b", 1), nil, 400},
		{"foreign session", accountUnlinkBody(false), func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("B", 42) + "A"})
		}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := accountUnlinkFixture(t)
			w := serveAccountUnlinkFeature(t, f.config, accountUnlinkRequest(tc.body, tc.mutate))
			if w.Code != tc.status || f.proofs.calls != 0 || f.local.calls != 0 || f.revocation.calls != 0 {
				t.Fatal("the request was not refused before the owners", w.Code, w.Body.String())
			}
		})
	}
	// A session without synchronizer state, or a deployment without the
	// session's key version, cannot pass the CSRF check.
	for name, edit := range map[string]func(*testing.T, *accountUnlinkTestFixture){
		"no synchronizer state": func(t *testing.T, f *accountUnlinkTestFixture) {
			spec, err := f.session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			plain, err := session.NewSession(spec)
			if err != nil {
				t.Fatal(err)
			}
			f.reader.observation.Session = plain
		},
		"unknown key version": func(t *testing.T, f *accountUnlinkTestFixture) {
			other, err := session.NewCSRFKey(2, []byte(strings.Repeat("d", 32)))
			if err != nil {
				t.Fatal(err)
			}
			f.config.CSRFKeys = []session.CSRFKey{other}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := accountUnlinkFixture(t)
			edit(t, f)
			if w := serveAccountUnlinkFeature(t, f.config, accountUnlinkRequest(accountUnlinkBody(false), nil)); w.Code != http.StatusForbidden || f.proofs.calls != 0 {
				t.Fatal("the CSRF check passed", w.Code)
			}
		})
	}
	f := accountUnlinkFixture(t)
	f.config.Revocation = nil
	if w := serveAccountUnlinkFeature(t, f.config, accountUnlinkRequest(accountUnlinkBody(true), nil)); w.Code != 400 || f.local.calls != 0 {
		t.Fatal("provider revocation was accepted without a revocation owner", w.Code)
	}
}

// The primary proof must be exactly this user's unlink proof; a missing or
// invalid proof is denied, and the unlink owners' outcomes are mapped.
func TestAccountUnlinkMatchesTheProofAndMapsOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*accountUnlinkTestFixture)
		status int
		code   string
		unlink int
	}{
		{"invalid proof", func(f *accountUnlinkTestFixture) { f.proofs.err = auth.ErrInvalidProof }, 403, "denied", 0},
		{"proof outage", func(f *accountUnlinkTestFixture) { f.proofs.err = errors.New("outage") }, 503, "unavailable", 0},
		{"other proof", func(f *accountUnlinkTestFixture) { f.proofs.record.Proof.Proof.ID = "other-proof-abcdefghijklmn" }, 403, "denied", 0},
		{"other tenant", func(f *accountUnlinkTestFixture) { f.proofs.record.Proof.Proof.Tenant = "tenant-b" }, 403, "denied", 0},
		{"other subject", func(f *accountUnlinkTestFixture) { f.proofs.record.Proof.Proof.Subject = "user-b" }, 403, "denied", 0},
		{"other action", func(f *accountUnlinkTestFixture) { f.proofs.record.Proof.Action = "identity.account.delete" }, 403, "denied", 0},
		{"conflict", func(f *accountUnlinkTestFixture) { f.local.err = identity.ConflictError{} }, 409, "conflict", 1},
		{"not committed", func(f *accountUnlinkTestFixture) { f.local.result.CommitOutcome = identity.CommitOutcomeNotCommitted }, 503, "unavailable", 1},
		{"zero version", func(f *accountUnlinkTestFixture) { f.local.result.Version = 0 }, 503, "unavailable", 1},
		{"unexpected provider outcome", func(f *accountUnlinkTestFixture) { f.local.result.ProviderOutcome = identity.ProviderRevocationPending }, 503, "unavailable", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := accountUnlinkFixture(t)
			tc.edit(f)
			w := serveAccountUnlinkFeature(t, f.config, accountUnlinkRequest(accountUnlinkBody(false), nil))
			if body := unlinkBody(t, w); w.Code != tc.status || body["error"] != tc.code || f.local.calls != tc.unlink {
				t.Fatal("the outcome was not mapped", w.Code, w.Body.String())
			}
		})
	}
}

// The keyed secret budget is enforced before the proof lookup, and an
// unknown rate outcome is unavailable.
func TestAccountUnlinkRateAdmission(t *testing.T) {
	f := accountUnlinkFixture(t)
	f.rate.reject = true
	w := serveAccountUnlinkFeature(t, f.config, accountUnlinkRequest(accountUnlinkBody(false), nil))
	if body := unlinkBody(t, w); w.Code != http.StatusTooManyRequests || body["error"] != "rate_limited" || w.Header().Get("Retry-After") == "" || f.proofs.calls != 0 {
		t.Fatal("the unlink budget was not enforced before the proof lookup", w.Code, w.Body.String())
	}
	failing := accountUnlinkFixture(t)
	failing.rate.failed = true
	if w := serveAccountUnlinkFeature(t, failing.config, accountUnlinkRequest(accountUnlinkBody(false), nil)); w.Code != http.StatusServiceUnavailable || failing.proofs.calls != 0 {
		t.Fatal("an unknown rate outcome reached the proof lookup", w.Code)
	}
}

// Construction refuses missing owners, an unusable CSRF key set and a
// cookie policy without a name.
func TestAccountUnlinkFeatureRefusesIncompleteConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*AccountUnlinkConfig){
		"no sessions":       func(c *AccountUnlinkConfig) { c.Sessions = nil },
		"no rate":           func(c *AccountUnlinkConfig) { c.Rate = nil },
		"no service":        func(c *AccountUnlinkConfig) { c.Service = nil },
		"typed nil revoker": func(c *AccountUnlinkConfig) { c.Revocation = (*accountUnlinkTestService)(nil) },
		"no proofs":         func(c *AccountUnlinkConfig) { c.Proofs = nil },
		"no policy":         func(c *AccountUnlinkConfig) { c.PolicyRevision = 0 },
		"no clock":          func(c *AccountUnlinkConfig) { c.Now = nil },
		"no csrf keys":      func(c *AccountUnlinkConfig) { c.CSRFKeys = nil },
		"five csrf keys":    func(c *AccountUnlinkConfig) { c.CSRFKeys = distinctCSRFKeys(t, 5) },
		"repeated key":      func(c *AccountUnlinkConfig) { c.CSRFKeys = append(c.CSRFKeys, c.CSRFKeys[0]) },
		"zero key":          func(c *AccountUnlinkConfig) { c.CSRFKeys = []session.CSRFKey{{}} },
		"no cookie":         func(c *AccountUnlinkConfig) { c.Cookie = session.CookiePolicy{} },
		"no network":        func(c *AccountUnlinkConfig) { c.Network = identityhttp.NetworkConfig{} },
		"no origin":         func(c *AccountUnlinkConfig) { c.Origin = "" },
		"no duration":       func(c *AccountUnlinkConfig) { c.MaximumDuration = 0 },
	} {
		f := accountUnlinkFixture(t)
		edit(&f.config)
		if _, err := NewAccountUnlinkFeature(f.config); err == nil {
			t.Fatal(name, "was admitted")
		}
	}
	// The count bound admits exactly four distinct versions.
	f := accountUnlinkFixture(t)
	f.config.CSRFKeys = distinctCSRFKeys(t, 4)
	if _, err := NewAccountUnlinkFeature(f.config); err != nil {
		t.Fatal("four distinct CSRF key versions were refused", err)
	}
}

// distinctCSRFKeys returns n keys with versions 1..n.
func distinctCSRFKeys(t *testing.T, n int) []session.CSRFKey {
	t.Helper()
	keys := make([]session.CSRFKey, n)
	for i := range keys {
		key, err := session.NewCSRFKey(uint32(i+1), []byte(strings.Repeat(string(rune('e'+i)), 32)))
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	return keys
}
