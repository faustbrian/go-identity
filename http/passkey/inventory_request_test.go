package passkeyhttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

// scriptedInventory answers the single native inventory read a row chooses.
type scriptedInventory struct {
	calls int
	last  passkey.InventoryRequest
	page  passkey.InventoryPage
	err   error
}

func (s *scriptedInventory) List(_ context.Context, r passkey.InventoryRequest) (passkey.InventoryPage, error) {
	s.calls++
	s.last = r
	return s.page, s.err
}

func inventoryFixture(t *testing.T) (InventoryConfig, *scriptedInventory, *observedSession, *http.Cookie) {
	t.Helper()
	c, _, reader, cookie, _, _ := registrationFixture(t)
	store, err := memory.New(memory.Options{MaxKeys: 512, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: &parserRates{store}, Namespace: "passkey-list", Now: c.Now, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }, MaximumDuration: time.Second, EmergencyMaximumKeys: 64})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	owner := &scriptedInventory{}
	return InventoryConfig{Network: c.Network, Sessions: c.Sessions, Service: owner, Rate: rate, SessionCookie: c.SessionCookie, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}, owner, reader, cookie
}

func listRequest(cookie *http.Cookie, query string) *http.Request {
	r := signinRequest("list", "", cookie, nil)
	r.Method, r.Body, r.ContentLength = http.MethodGet, http.NoBody, 0
	r.Header.Del("Content-Type")
	r.Header.Del("Origin")
	r.URL.RawQuery = query
	r.RequestURI = r.URL.RequestURI()
	return r
}

func inventoryItem(created time.Time) passkey.CredentialMetadata {
	return passkey.CredentialMetadata{ReferenceID: "AAAAAAAAAAAAAAAAAAAAAg", Version: 1, State: "active", Label: "Personal key", CreatedAt: created}
}

// distinctItem gives every metadata field a value no other field shares.
func distinctItem(now time.Time) passkey.CredentialMetadata {
	used := now.Add(-2 * time.Minute)
	return passkey.CredentialMetadata{ReferenceID: "AAAAAAAAAAAAAAAAAAAAAg", Version: 7, State: "active", Label: "Distinct label", AAGUID: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, BackupEligible: true, BackupState: false, CreatedAt: now.Add(-5 * time.Minute), LastUsedAt: &used}
}

func TestListHandlerRefusesEveryInvalidConfiguration(t *testing.T) {
	base, _, _, _ := inventoryFixture(t)
	if _, err := NewListHandler(base); err != nil {
		t.Fatal("the fixture configuration was refused", err)
	}
	for name, mutate := range map[string]func(*InventoryConfig){
		"no sessions":        func(c *InventoryConfig) { c.Sessions = nil },
		"no service":         func(c *InventoryConfig) { c.Service = nil },
		"no rate":            func(c *InventoryConfig) { c.Rate = nil },
		"no policy revision": func(c *InventoryConfig) { c.PolicyRevision = 0 },
		"no clock":           func(c *InventoryConfig) { c.Now = nil },
		"duration too short": func(c *InventoryConfig) { c.MaximumDuration = time.Millisecond - 1 },
		"duration too long":  func(c *InventoryConfig) { c.MaximumDuration = 30*time.Second + 1 },
		"invalid network":    func(c *InventoryConfig) { c.Network.TenantHosts = nil },
		"invalid limits":     func(c *InventoryConfig) { c.Network.Limits = identityhttp.Limits{} },
		"invalid cookie":     func(c *InventoryConfig) { c.SessionCookie = session.CookiePolicy{} },
	} {
		c := base
		mutate(&c)
		if h, err := NewListHandler(c); h != nil || err == nil {
			t.Fatal("an invalid list configuration was accepted", name)
		}
	}
}

// Every request shape other than a bare GET of the list path with at most one
// valid after and limit is refused before the session read and native list.
func TestListHandlerRefusesEveryForeignRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		query  string
		mutate func(*http.Request)
		status int
	}{
		"other path":   {"", func(r *http.Request) { r.URL.Path = "/v1/passkey/other" }, 404},
		"escaped path": {"", func(r *http.Request) { r.URL.RawPath = "/v1/passkey%2Flist" }, 404},
		"post":         {"", func(r *http.Request) { r.Method = http.MethodPost }, 405},
		"body length":  {"", func(r *http.Request) { r.ContentLength = 1 }, 400},
		"chunked body": {"", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, 400},
		"body reader": {"", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("x"))
		}, 400},
		"trailer":         {"", func(r *http.Request) { r.Trailer = http.Header{"X": {"y"}} }, 400},
		"forced query":    {"", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		"idempotency key": {"", func(r *http.Request) { r.Header.Set("Idempotency-Key", "original") }, 400},
		"authorization":   {"", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") }, 400},
		"csrf header":     {"", func(r *http.Request) { r.Header.Set("X-CSRF-Token", "synthetic") }, 400},
		"repeated limit":  {"limit=1&limit=2", nil, 400},
		"invalid after":   {"after=bad%00cursor", nil, 400},
		"zero limit":      {"limit=0", nil, 400},
		"limit too large": {"limit=101", nil, 400},
		"padded limit":    {"limit=01", nil, 400},
		"word limit":      {"limit=ten", nil, 400},
		"target user":     {"userID=other", nil, 400},
		"unknown host":    {"", func(r *http.Request) { r.Host = "other.example" }, 421},
		"plain http":      {"", func(r *http.Request) { r.TLS = nil }, 403},
		"other origin":    {"", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		"two origins": {"", func(r *http.Request) {
			r.Header["Origin"] = []string{"https://tenant.example", "https://tenant.example"}
		}, 400},
		"two session cookies": {"", func(r *http.Request) { r.Header.Add("Cookie", sessionCookieHeader(r)) }, 400},
		"malformed token":     {"", func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session=short") }, 400},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, reader, cookie := inventoryFixture(t)
			h, err := NewListHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := listRequest(cookie, tc.query)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.calls != 0 || reader.reads != 0 {
				t.Fatal("a foreign list request reached the session or native list", w.Code, owner.calls, reader.reads, w.Body.String())
			}
		})
	}
}

// Authentication, rate and session freshness gate the native read, and the
// delivered page is exactly the native page's valid metadata.
func TestListHandlerDeliversOnlyAValidOwnedPage(t *testing.T) {
	for name, tc := range map[string]struct {
		query     string
		noCookie  bool
		closeRate bool
		session   func(*observedSession, time.Time)
		page      func(time.Time) passkey.InventoryPage
		err       error
		status    int
		calls     int
	}{
		"no session cookie": {noCookie: true, status: 401},
		"absent session":    {session: func(o *observedSession, _ time.Time) { o.observation = session.SessionObservation{} }, status: 401},
		"lapsed session":    {session: func(o *observedSession, now time.Time) { o.observation.ValidUntil = now.Add(-time.Second) }, status: 503},
		"closed rate":       {closeRate: true, status: 503},
		"native denial":     {err: identity.ForbiddenError{}, status: 403, calls: 1},
		"page too long": {query: "limit=1", page: func(now time.Time) passkey.InventoryPage {
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{inventoryItem(now), inventoryItem(now)}}
		}, status: 503, calls: 1},
		"invalid next": {page: func(now time.Time) passkey.InventoryPage {
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{inventoryItem(now)}, Next: "bad cursor"}
		}, status: 503, calls: 1},
		"invalid reference": {page: func(now time.Time) passkey.InventoryPage {
			item := inventoryItem(now)
			item.ReferenceID = "bad reference"
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{item}}
		}, status: 503, calls: 1},
		"zero version": {page: func(now time.Time) passkey.InventoryPage {
			item := inventoryItem(now)
			item.Version = 0
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{item}}
		}, status: 503, calls: 1},
		"long label": {page: func(now time.Time) passkey.InventoryPage {
			item := inventoryItem(now)
			item.Label = strings.Repeat("a", 129)
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{item}}
		}, status: 503, calls: 1},
		"invalid label": {page: func(now time.Time) passkey.InventoryPage {
			item := inventoryItem(now)
			item.Label = "\xff"
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{item}}
		}, status: 503, calls: 1},
		"zero creation": {page: func(time.Time) passkey.InventoryPage {
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{inventoryItem(time.Time{})}}
		}, status: 503, calls: 1},
		"valid page": {query: "after=AAAAAAAAAAAAAAAAAAAAAQ&limit=2", page: func(now time.Time) passkey.InventoryPage {
			return passkey.InventoryPage{Credentials: []passkey.CredentialMetadata{distinctItem(now)}, Next: "AAAAAAAAAAAAAAAAAAAAAw"}
		}, status: 200, calls: 1},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, reader, cookie := inventoryFixture(t)
			now := c.Now()
			if tc.session != nil {
				tc.session(reader, now)
			}
			if tc.page != nil {
				owner.page = tc.page(now)
			}
			owner.err = tc.err
			h, err := NewListHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			if tc.closeRate {
				if err := c.Rate.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if tc.noCookie {
				cookie = nil
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, listRequest(cookie, tc.query))
			if w.Code != tc.status || owner.calls != tc.calls || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("the list handler delivered the wrong outcome", w.Code, owner.calls, w.Body.String())
			}
			if tc.status != 200 {
				return
			}
			var out InventoryResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Credentials) != 1 || out.Next != "AAAAAAAAAAAAAAAAAAAAAw" || owner.last.After != "AAAAAAAAAAAAAAAAAAAAAQ" || owner.last.Limit != 2 || owner.last.Caller.Request.Subject.ID != "user-a" {
				t.Fatal("the native page was not delivered exactly", w.Body.String(), owner.last.After, owner.last.Limit)
			}
			// Every field carries a distinct value, so a swapped positional copy
			// in the handler cannot pass.
			native := distinctItem(now)
			want := CredentialMetadata{ReferenceID: native.ReferenceID, Version: native.Version, State: native.State, Label: native.Label, AAGUID: native.AAGUID, BackupEligible: native.BackupEligible, BackupState: native.BackupState, CreatedAt: native.CreatedAt.UTC(), LastUsedAt: native.LastUsedAt}
			got := out.Credentials[0]
			if got.ReferenceID != want.ReferenceID || got.Version != want.Version || got.State != want.State || got.Label != want.Label || got.AAGUID != want.AAGUID || got.BackupEligible != want.BackupEligible || got.BackupState != want.BackupState || !got.CreatedAt.Equal(want.CreatedAt) || got.LastUsedAt == nil || !got.LastUsedAt.Equal(*want.LastUsedAt) {
				t.Fatal("a delivered item field differs from the native item", got, want)
			}
		})
	}
}

// limitedSafeRates denies every safe admission as rate limited.
type limitedSafeRates struct{ *parserRates }

func (*limitedSafeRates) AdmitStrict(ctx context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	if err := ctx.Err(); err != nil {
		return ratelimit.Decision{}, err
	}
	return ratelimit.Decision{Allowed: false, Limit: r.Policy.Limit(), Reset: r.Now.Add(r.Policy.Period()), Reason: ratelimit.ReasonLimited, RetryAfter: time.Minute}, ratelimit.ErrRejected
}

func (*limitedSafeRates) AdmitAtomicStrict(ctx context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	if err := ctx.Err(); err != nil {
		return ratelimit.AtomicBatchDecision{}, err
	}
	out := ratelimit.AtomicBatchDecision{CommandID: r.CommandID, Decisions: make([]ratelimit.Decision, len(r.Requests))}
	for i, request := range r.Requests {
		out.Decisions[i] = ratelimit.Decision{Allowed: false, Limit: request.Policy.Limit(), Reset: request.Now.Add(request.Policy.Period()), Reason: ratelimit.ReasonLimited, RetryAfter: time.Minute}
	}
	return out, ratelimit.ErrRejected
}

// steppedClock keeps the original time for its first calls, then jumps past
// every session lease, so a later freshness check fails alone.
func steppedClock(now time.Time, fresh int) func() time.Time {
	calls := 0
	return func() time.Time {
		calls++
		if calls > fresh {
			return now.Add(time.Hour)
		}
		return now
	}
}

// A rate denial and a session that lapses between admission phases each stop
// before the native read; a malformed query never reaches the session.
func TestListHandlerRefusesLimitedAndLapsingRequests(t *testing.T) {
	for name, tc := range map[string]struct {
		query   string
		limited bool
		fresh   int
		status  int
		reads   int
	}{
		"malformed query":      {query: "limit=%zz", status: 400},
		"rate limited":         {limited: true, status: 429, reads: 1},
		"lapsed before admit":  {fresh: 1, status: 503, reads: 1},
		"lapsed before handle": {fresh: 2, status: 503, reads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, reader, cookie := inventoryFixture(t)
			if tc.limited {
				store, err := memory.New(memory.Options{MaxKeys: 64, Shards: 1})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { store.Close() })
				c.Rate, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: &limitedSafeRates{&parserRates{store}}, Namespace: "passkey-list-limited", Now: c.Now, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }, MaximumDuration: time.Second, EmergencyMaximumKeys: 64})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Rate.Close() })
			}
			if tc.fresh != 0 {
				c.Now = steppedClock(c.Now(), tc.fresh)
			}
			h, err := NewListHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, listRequest(cookie, tc.query))
			if w.Code != tc.status || owner.calls != 0 || reader.reads != tc.reads {
				t.Fatal("a limited or lapsing list request reached the native read", w.Code, owner.calls, reader.reads, w.Body.String())
			}
			if tc.limited && w.Header().Get("Retry-After") == "" {
				t.Fatal("a rate denial lost its retry bound")
			}
		})
	}
}
