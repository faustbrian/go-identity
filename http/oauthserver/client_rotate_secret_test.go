package oauthserverhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

const clientRotateSecretFixturePath = "/v1/oauth-server/client-rotate-secret"
const clientRotateSecretFixtureBody = `{"clientID":"` + clientReadFixtureID + `","version":7,"overlapMicroseconds":3600000000}`

// Only the native rotation and atomic rate-storage ports are substituted.
// Durable authority, overlap retirement and replay need native/Reference proof.
type clientRotateSecretOwner struct {
	request           oauth.ClientSecretRotationRequest
	result            oauth.ClientSecretRotationResult
	err               error
	rates             *consentDeleteRates
	chargesBeforeCall []int
	deadline          time.Time
	afterCall         func()
}

func (s *clientRotateSecretOwner) ClientRotateSecret(ctx context.Context, in oauth.ClientSecretRotationRequest) (oauth.ClientSecretRotationResult, error) {
	s.request = in
	s.chargesBeforeCall = append(s.chargesBeforeCall, len(s.rates.requests))
	s.deadline, _ = ctx.Deadline()
	if s.afterCall != nil {
		s.afterCall()
	}
	return s.result, s.err
}

type clientRotateSecretFixture struct {
	config ClientRotateSecretConfig
	base   clientCreateFixture
	native *clientRotateSecretOwner
}

func newClientRotateSecretFixture(t *testing.T) clientRotateSecretFixture {
	t.Helper()
	f := newClientCreateFixture(t, false)
	native := &clientRotateSecretOwner{rates: f.base.rates, result: oauth.ClientSecretRotationResult{
		Client: f.native.result.Client, Secret: f.native.result.Secret,
		Completion: f.native.result.Completion, PredecessorExpiresAt: f.config.Now().Add(time.Hour),
	}}
	native.result.Client.Version = 8
	return clientRotateSecretFixture{config: ClientRotateSecretConfig{
		Native: native, Owner: f.config.Owner, Sessions: f.config.Sessions,
		SessionCookie: f.config.SessionCookie, Network: f.config.Network,
		Origin: f.config.Origin, TenantID: f.config.TenantID,
		Rate: f.base.config.Rate, Now: f.config.Now, MaximumDuration: time.Second,
	}, base: f, native: native}
}

func (f clientRotateSecretFixture) router(t *testing.T) http.Handler {
	t.Helper()
	op, err := NewClientRotateSecretOperation(f.config)
	if err != nil {
		t.Fatal("cannot select managed-client secret rotation", err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Managed rotation", Version: "1"},
	}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("rotation did not compose with real router/OpenAPI", err)
	}
	if len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
		t.Fatal("rotation construction performed native or rate IO")
	}
	return h
}

func (f clientRotateSecretFixture) request(body string) *http.Request {
	r := f.base.base.request(body)
	r.URL.Path, r.RequestURI = clientRotateSecretFixturePath, clientRotateSecretFixturePath
	r.Header.Set("Idempotency-Key", "original-client-rotate-secret")
	return r
}

func clientRotateSecretResponse(t *testing.T, h http.Handler, r *http.Request, status int) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("rotation status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" ||
		w.Header().Get("Location") != "" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("rotation cached, changed cookies, redirected or omitted JSON")
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatal("rotation did not return JSON")
	}
	for _, incidental := range []string{"original-client-rotate-secret", "198.51.100.7", "__Host-session"} {
		if strings.Contains(w.Body.String(), incidental) {
			t.Fatal("rotation disclosed incidental custody")
		}
	}
	return w, body
}

func TestClientRotateSecretHTTPPreservesOriginalCustodyAndRevealsOnlyFreshCommit(t *testing.T) {
	f := newClientRotateSecretFixture(t)
	h := f.router(t)
	before := f.base.base.reader.observed
	for attempt := 0; attempt < 2; attempt++ {
		f.native.result.Completion.Replayed = attempt > 0
		// Keep the same secret in the fake result: transport must suppress it
		// even if a replay result incorrectly retains revealable custody.
		_, body := clientRotateSecretResponse(t, h, f.request(clientRotateSecretFixtureBody), http.StatusOK)
		var secret string
		if raw, present := body["clientSecret"]; present {
			if json.Unmarshal(raw, &secret) != nil || attempt > 0 {
				t.Fatal("replay returned successor custody")
			}
		}
		if attempt == 0 && secret != f.base.expectedSecret {
			t.Fatal("fresh committed rotation did not reveal the native successor")
		}
		var client struct {
			ID      string `json:"id"`
			Version uint64 `json:"version"`
		}
		var completion consentDeleteCompletion
		var predecessor time.Time
		if json.Unmarshal(body["client"], &client) != nil || client.ID != clientReadFixtureID || client.Version != 8 ||
			json.Unmarshal(body["completion"], &completion) != nil || completion.Outcome != "committed" ||
			completion.CommandID != f.native.result.Completion.CommandID || completion.Replayed != (attempt > 0) ||
			json.Unmarshal(body["predecessorExpiresAt"], &predecessor) != nil || !predecessor.Equal(f.native.result.PredecessorExpiresAt) {
			t.Fatal("rotation changed exact native successor, completion or predecessor expiry")
		}
		in := f.native.request.Management
		csrf, csrfErr := in.CSRF.Reveal()
		key, keyErr := identity.NewIdempotencyKey([]byte("original-client-rotate-secret"))
		wantKey, wantKeyErr := key.Digest([32]byte{1})
		gotKey, gotKeyErr := in.RequestKey.Digest([32]byte{1})
		if csrfErr != nil || keyErr != nil || wantKeyErr != nil || gotKeyErr != nil || csrf != f.base.base.csrf || wantKey != gotKey ||
			in.Owner != f.config.Owner || in.TenantID != f.config.TenantID || in.ClientID != clientReadFixtureID || in.Version != 7 ||
			in.Session.Token() != f.base.base.browser || in.Origin != string(f.config.Origin) || in.Network != "198.51.100.7" ||
			in.Public || in.DeviceAuthorization || in.Workload != nil || in.SubjectRegistration != nil ||
			len(in.Redirects) != 0 || len(in.Scopes) != 0 || len(in.PostLogoutRedirects) != 0 || f.native.request.Overlap != time.Hour {
			t.Fatal("rotation changed original key/CSRF, owner/version, overlap or registration metadata")
		}
		debits := f.base.base.rates.requests
		if len(debits) != attempt+1 || len(f.native.chargesBeforeCall) != attempt+1 || f.native.chargesBeforeCall[attempt] != attempt+1 || len(debits[attempt].Requests) != 2 {
			t.Fatal("rotation did not debit standard rate.secret exactly once before native work")
		}
		for i, debit := range debits[attempt].Requests {
			if debit.Cost != 1 || attempt > 0 && debit.Key != debits[0].Requests[i].Key {
				t.Fatal("rotation changed standard shared buckets or double-charged")
			}
		}
		if attempt > 0 && debits[0].CommandID != debits[1].CommandID {
			t.Fatal("original keyed rotation retry changed debit command")
		}
		if f.native.deadline.IsZero() || f.native.deadline.After(before.ValidUntil) || f.base.base.reader.observed != before {
			t.Fatal("rotation renewed original session/freshness or used unbounded native work")
		}
	}
}

func TestClientRotateSecretHTTPRequiresCurrentOrdinaryPasswordAndOriginalCustody(t *testing.T) {
	for _, mode := range []string{"missing cookie", "inactive session", "stale password", "missing synchronizer", "missing key", "duplicate key"} {
		t.Run(mode, func(t *testing.T) {
			f := newClientRotateSecretFixture(t)
			h := f.router(t)
			r := f.request(clientRotateSecretFixtureBody)
			status := http.StatusForbidden
			switch mode {
			case "missing cookie":
				r.Header.Del("Cookie")
			case "inactive session":
				f.base.base.reader.observed.Active = false
			case "stale password":
				bindings, err := f.base.base.reader.observed.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				bindings.Authentication.Proof.IssuedAt = f.config.Now().Add(-16 * time.Minute)
				bindings.Authentication.Proof.ExpiresAt = f.config.Now().Add(-14 * time.Minute)
				f.base.base.reader.observed.Session, err = session.NewSession(bindings)
				if err != nil {
					t.Fatal(err)
				}
			case "missing synchronizer":
				r.Header.Del("X-CSRF-Token")
			case "missing key":
				r.Header.Del("Idempotency-Key")
				status = http.StatusBadRequest
			case "duplicate key":
				r.Header.Add("Idempotency-Key", "other-rotation")
				status = http.StatusBadRequest
			}
			clientRotateSecretResponse(t, h, r, status)
			if len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
				t.Fatal("rotation admitted work without original current custody")
			}
		})
	}
}

func TestClientRotateSecretHTTPRejectsInferredSelectorsAndOverlap(t *testing.T) {
	for _, body := range []string{
		`{"clientID":"` + clientReadFixtureID + `","version":7}`,
		`{"clientID":"` + clientReadFixtureID + `","version":0,"overlapMicroseconds":0}`,
		`{"clientID":"static-client","version":7,"overlapMicroseconds":0}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"overlapMicroseconds":-1}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"overlapMicroseconds":86400000001}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"overlapMicroseconds":0.5}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"overlapMicroseconds":0,"owner":"other"}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"overlapMicroseconds":0,"clientSecret":"caller-selected"}`,
	} {
		t.Run(body, func(t *testing.T) {
			f := newClientRotateSecretFixture(t)
			_, result := clientRotateSecretResponse(t, f.router(t), f.request(body), http.StatusBadRequest)
			if len(result) != 1 || string(result["error"]) != `"invalid_request"` || len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
				t.Fatal("rotation accepted request-controlled authority, inferred overlap or caller secret")
			}
		})
	}
}

func TestClientRotateSecretHTTPNeverRevealsFailedOrUncertainNativeResult(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		outcome identity.CommitOutcome
		status  int
		code    string
	}{
		{"denied", oauth.ErrAccessDenied, identity.CommitOutcomeInvalid, 403, "authorization_denied"},
		{"unavailable", oauth.ErrUnavailable, identity.CommitOutcomeInvalid, 503, "temporarily_unavailable"},
		{"unknown", oauth.ErrUnavailable, identity.CommitOutcomeUnknown, 503, "unknown_completion"},
		{"uncommitted", nil, identity.CommitOutcomeInvalid, 503, "unknown_completion"},
		{"in progress", nil, identity.CommitOutcomeInProgress, 409, "in_progress"},
		{"conflict", oauth.ErrClientConflict, identity.CommitOutcomeConflict, 409, "conflict"},
		{"error after commit", oauth.ErrUnavailable, identity.CommitOutcomeCommitted, 503, "unknown_completion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClientRotateSecretFixture(t)
			f.native.err, f.native.result.Completion.Outcome = tc.err, tc.outcome
			w, body := clientRotateSecretResponse(t, f.router(t), f.request(clientRotateSecretFixtureBody), tc.status)
			if len(body) != 1 || string(body["error"]) != `"`+tc.code+`"` || strings.Contains(w.Body.String(), f.base.expectedSecret) {
				t.Fatal("failed/ambiguous rotation disclosed custody or changed native error envelope")
			}
			if len(f.native.chargesBeforeCall) != 1 || f.native.chargesBeforeCall[0] != 1 {
				t.Fatal("rotation native failure skipped or doubled secret admission")
			}
		})
	}
}

func TestClientRotateSecretHTTPRejectsMismatchedCommittedSuccessor(t *testing.T) {
	for _, mode := range []string{"other client", "old version", "public client", "other owner", "missing secret"} {
		t.Run(mode, func(t *testing.T) {
			f := newClientRotateSecretFixture(t)
			switch mode {
			case "other client":
				f.native.result.Client.ID = "managed.other"
			case "old version":
				f.native.result.Client.Version = 7
			case "public client":
				f.native.result.Client.Public = true
			case "other owner":
				owner, err := oauth.NewPlatformOwner("other-platform")
				if err != nil {
					t.Fatal(err)
				}
				f.native.result.Client.Owner = owner
			case "missing secret":
				f.native.result.Secret = oauth.Token{}
			}
			w, body := clientRotateSecretResponse(t, f.router(t), f.request(clientRotateSecretFixtureBody), http.StatusServiceUnavailable)
			if len(body) != 1 || string(body["error"]) != `"unknown_completion"` || strings.Contains(w.Body.String(), f.base.expectedSecret) {
				t.Fatal("rotation exposed an unvalidated or unrelated committed successor")
			}
		})
	}
}

type clientRotateSecretFailedRates struct {
	*consentDeleteRates
	deny bool
}

func (s *clientRotateSecretFailedRates) AdmitAtomicStrict(_ context.Context, in ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	s.requests = append(s.requests, in)
	if !s.deny {
		return ratelimit.AtomicBatchDecision{}, ratelimit.UnknownOutcome(nil)
	}
	out := ratelimit.AtomicBatchDecision{CommandID: in.CommandID, Allowed: false}
	for _, request := range in.Requests {
		out.Decisions = append(out.Decisions, ratelimit.Decision{
			Allowed: false, Remaining: 0, Limit: request.Policy.Limit(),
			Reset: request.Now.Add(request.Policy.Period()), Reason: ratelimit.ReasonLimited, RetryAfter: time.Second,
		})
	}
	return out, ratelimit.ErrRejected
}

func TestClientRotateSecretHTTPRateFailureNeverCallsNativeOrRevealsSecret(t *testing.T) {
	for _, deny := range []bool{false, true} {
		name := "unknown rate completion"
		if deny {
			name = "known denial"
		}
		t.Run(name, func(t *testing.T) {
			f := newClientRotateSecretFixture(t)
			backend := &clientRotateSecretFailedRates{consentDeleteRates: f.base.base.rates, deny: deny}
			rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
				Shared: backend, Namespace: "rotation-failure", Key: [32]byte{1}, Now: f.config.Now, MaximumDuration: time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rate.Close() })
			f.config.Rate = rate
			status := http.StatusServiceUnavailable
			if deny {
				status = http.StatusTooManyRequests
			}
			w, body := clientRotateSecretResponse(t, f.router(t), f.request(clientRotateSecretFixtureBody), status)
			if len(body) != 1 || string(body["error"]) != `"temporarily_unavailable"` || strings.Contains(w.Body.String(), f.base.expectedSecret) ||
				len(f.native.chargesBeforeCall) != 0 || len(backend.requests) != 1 {
				t.Fatal("failed rate admission called native, revealed custody or lost native error envelope")
			}
			if deny && w.Header().Get("Retry-After") == "" {
				t.Fatal("known rate denial omitted retry delay")
			}
		})
	}
}

func TestClientRotateSecretHTTPDoesNotRevealAfterOriginalSessionExpires(t *testing.T) {
	f := newClientRotateSecretFixture(t)
	// The native result remains committed; this case requires the original
	// observation's deadline, not a second read that can silently renew it.
	deadline := f.base.base.reader.observed.ValidUntil
	// The closure is shared by the handler and the test, not a replaced config.
	now := f.config.Now()
	f.config.Now = func() time.Time { return now }
	f.native.afterCall = func() { now = deadline }
	w, body := clientRotateSecretResponse(t, f.router(t), f.request(clientRotateSecretFixtureBody), http.StatusServiceUnavailable)
	if len(body) != 1 || string(body["error"]) != `"unknown_completion"` || strings.Contains(w.Body.String(), f.base.expectedSecret) {
		t.Fatal("rotation revealed committed custody after original session deadline")
	}
}

func TestClientRotateSecretHTTPRemainsOffWithoutExplicitSelection(t *testing.T) {
	f := newClientRotateSecretFixture(t)
	h, _ := f.base.router(t)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, f.request(clientRotateSecretFixtureBody))
	if w.Code != http.StatusNotFound || len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
		t.Fatal("existing client creation implicitly selected secret rotation")
	}
}
