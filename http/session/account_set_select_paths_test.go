package sessionhttp_test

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

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// Every malformed selection, refused or stale container, missing member or
// slot cookie, and native result that does not prove the requested switch is
// refused with its exact status and code; nothing malformed reaches native.
func TestAccountSetSelectionRefusesEveryUnprovenPath(t *testing.T) {
	fixture := newFixture(t, session.CredentialCookie)
	browser, container := newAccountSetCookie(t)
	scope := accountSetBrowserScope()
	scope.ContainerID = browser.ContainerID
	caller := session.SessionSetMember{SessionID: "caller-session", FamilyID: "caller-family", UserID: "caller-user", Slot: 1}
	targetMember := session.SessionSetMember{SessionID: "target-session", FamilyID: "target-family", UserID: "target-user", Slot: 2}
	newSet := func(t *testing.T, containerID, active string, version uint64) session.SessionSet {
		t.Helper()
		set, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience, ContainerID: containerID,
			Version: version, ActiveSessionID: active, Members: []session.SessionSetMember{caller, targetMember}})
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	before, after := newSet(t, scope.ContainerID, caller.SessionID, 2), newSet(t, scope.ContainerID, targetMember.SessionID, 3)
	sample := func() string {
		t.Helper()
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	synchronizer := func() string {
		t.Helper()
		token, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	callerCookie, targetCookie := sample(), sample()
	callerCSRF, targetCSRF := synchronizer(), synchronizer()
	backend := &rebindDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "account-set-paths", Key: [32]byte{4}, Now: fixture.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	original, err := fixture.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	original.SessionID, original.FamilyID, original.UserID, original.Audience = targetMember.SessionID, targetMember.FamilyID, targetMember.UserID, scope.Audience
	original.Authentication.Proof.Subject, original.Authentication.Proof.Audience = string(targetMember.UserID), scope.Audience
	selected, err := session.NewSession(original)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	expires := fixture.config.Now().Add(time.Minute)
	committed := func() sessionhttp.AccountSetSelectionResult {
		return sessionhttp.AccountSetSelectionResult{Set: after, Session: selected, ExpiresAt: expires, Receipt: identity.CommandResult{
			Binding: identity.CommandBinding{CommandID: command, TenantID: scope.TenantID, ActorID: identity.ActorID(caller.UserID), UserID: targetMember.UserID, OperationID: "identity.session.select-active", RecordID: scope.ContainerID},
			Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{BeforeVersion: 2, AfterVersion: 3},
		}}
	}
	readSet, readExpires, readErr := before, expires, error(nil)
	// The operation's clock: armed by a container read, it expires from its
	// second later reading; rewound, it reads an hour behind the stamps.
	base := fixture.config.Now
	armOnRead, armed, rewound, reads := false, false, false, 0
	now := func() time.Time {
		if rewound {
			return base().Add(-time.Hour)
		}
		if armed {
			reads++
			if reads >= 2 {
				return base().Add(time.Hour)
			}
		}
		return base()
	}
	fixture.config.Network.TenantHosts = append(fixture.config.Network.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: scope.TenantID})
	result, nativeErr := committed(), error(nil)
	var selects int
	op, err := sessionhttp.NewAccountSetSelectionOperation(sessionhttp.AccountSetSelectionConfig{
		Network: fixture.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience,
		BootstrapKey: accountSetBootstrapKey(t), Rate: rate, Now: now, MaximumDuration: time.Second,
		ReadContainer: func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			armed = armOnRead
			return readSet, readExpires, readErr
		},
		SelectActive: func(context.Context, sessionhttp.AccountSetSelectionInput) (sessionhttp.AccountSetSelectionResult, error) {
			selects++
			return result, nativeErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(change func(*http.Request), target string) *http.Request {
		body := fmt.Sprintf(`{"containerID":%q,"targetSessionID":%q,"expectedSetVersion":2}`, scope.ContainerID, target)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/session/select-active", strings.NewReader(body))
		r.RequestURI = r.URL.RequestURI()
		r.Header.Set("Origin", scope.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "browser-original-request-key")
		r.Header.Set("X-Account-Set-Caller-Slot", "1")
		r.Header.Set("X-CSRF-Token", callerCSRF)
		r.Header.Set("X-Account-Set-Target-CSRF", targetCSRF)
		r.AddCookie(&container)
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: callerCookie})
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: targetCookie})
		if change != nil {
			change(r)
		}
		return r
	}
	withoutCookie := func(name string) func(*http.Request) {
		return func(r *http.Request) {
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, c := range cookies {
				if c.Name != name {
					r.AddCookie(c)
				}
			}
		}
	}
	for _, tc := range []struct {
		name    string
		setup   func()
		r       *http.Request
		status  int
		code    string
		commit  string
		allow   string
		natives int
	}{
		{"other path", nil, request(func(r *http.Request) { r.URL.Path = "/v1/session/select-actives" }, "target-session"), 404, "not_found", "none", "", 0},
		{"other method", nil, request(func(r *http.Request) { r.Method = http.MethodPut }, "target-session"), 405, "method_not_allowed", "none", "POST", 0},
		{"query", nil, request(func(r *http.Request) { r.URL.RawQuery = "a=b" }, "target-session"), 400, "invalid_request", "none", "", 0},
		{"foreign origin", nil, request(func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, "target-session"), 403, "origin_denied", "none", "", 0},
		{"caller slot out of range", nil, request(func(r *http.Request) { r.Header.Set("X-Account-Set-Caller-Slot", "9") }, "target-session"), 400, "invalid_request", "none", "", 0},
		{"no container cookie", nil, request(withoutCookie(container.Name), "target-session"), 403, "selection_denied", "none", "", 0},
		{"missing version", nil, request(func(r *http.Request) {
			body := fmt.Sprintf(`{"containerID":%q,"targetSessionID":"target-session"}`, scope.ContainerID)
			r.Body, r.ContentLength = ioNop(body), int64(len(body))
		}, "target-session"), 400, "invalid_request", "none", "", 0},
		{"other container", nil, request(func(r *http.Request) {
			body := `{"containerID":"other-container","targetSessionID":"target-session","expectedSetVersion":2}`
			r.Body, r.ContentLength = ioNop(body), int64(len(body))
		}, "target-session"), 403, "selection_denied", "none", "", 0},
		{"missing current synchronizer", nil, request(func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, "target-session"), 403, "selection_denied", "none", "", 0},
		{"missing target synchronizer", nil, request(func(r *http.Request) { r.Header.Del("X-Account-Set-Target-CSRF") }, "target-session"), 403, "selection_denied", "none", "", 0},
		{"container read refused", func() { readErr = session.ErrSessionSetForbidden }, request(nil, "target-session"), 403, "selection_denied", "none", "", 0},
		{"container read unavailable", func() { readErr = errors.New("storage down") }, request(nil, "target-session"), 503, "unavailable", "none", "", 0},
		{"foreign container scope", func() { readSet = newSet(t, "foreign-container", caller.SessionID, 2) }, request(nil, "target-session"), 503, "unavailable", "none", "", 0},
		{"elapsed container", func() { readExpires = fixture.config.Now() }, request(nil, "target-session"), 503, "unavailable", "none", "", 0},
		{"caller slot not a member", nil, request(func(r *http.Request) { r.Header.Set("X-Account-Set-Caller-Slot", "3") }, "target-session"), 403, "selection_denied", "none", "", 0},
		{"target not a member", nil, request(nil, "stranger-session"), 403, "selection_denied", "none", "", 0},
		{"caller cookie absent", nil, request(withoutCookie("__Host-identity-account-slot-1"), "target-session"), 403, "selection_denied", "none", "", 0},
		{"target cookie absent", nil, request(withoutCookie("__Host-identity-account-slot-2"), "target-session"), 403, "selection_denied", "none", "", 0},
		{"malformed caller cookie", nil, request(func(r *http.Request) {
			withoutCookie("__Host-identity-account-slot-1")(r)
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: "not-a-token"})
		}, "target-session"), 400, "invalid_request", "none", "", 0},
		{"malformed target cookie", nil, request(func(r *http.Request) {
			withoutCookie("__Host-identity-account-slot-2")(r)
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: "not-a-token"})
		}, "target-session"), 400, "invalid_request", "none", "", 0},
		// A receipt the transport cannot tie to this request may still
		// describe a commit: unknown, never none, and its command is not echoed.
		{"receipt for another actor", func() { result.Receipt.Binding.ActorID = "target-user" }, request(nil, "target-session"), 503, "unavailable", "unknown", "", 1},
		{"bound receipt without an outcome", func() {
			receipt := committed().Receipt
			receipt.Outcome = identity.CommitOutcomeInvalid
			result = sessionhttp.AccountSetSelectionResult{Receipt: receipt}
		}, request(nil, "target-session"), 503, "unavailable", "unknown", "", 1},
		{"native conflict outcome", func() {
			receipt := committed().Receipt
			receipt.Outcome = identity.CommitOutcomeConflict
			result = sessionhttp.AccountSetSelectionResult{Receipt: receipt}
		}, request(nil, "target-session"), 409, "conflict", "conflict", "", 1},
		{"native in progress", func() {
			receipt := committed().Receipt
			receipt.Outcome = identity.CommitOutcomeInProgress
			result = sessionhttp.AccountSetSelectionResult{Receipt: receipt}
		}, request(nil, "target-session"), 409, "in_progress", "in_progress", "", 1},
		{"committed with owner error", func() { nativeErr = session.ErrSessionSetConflict }, request(nil, "target-session"), 503, "unavailable", "committed", "", 1},
		{"committed without the switch", func() { result.Set = before }, request(nil, "target-session"), 503, "unavailable", "committed", "", 1},
		{"committed after expiry", func() { result.ExpiresAt = fixture.config.Now() }, request(nil, "target-session"), 503, "unavailable", "committed", "", 1},
		{"another host of the tenant", nil, request(func(r *http.Request) { r.Host = "other.example" }, "target-session"), 421, "misdirected_request", "none", "", 0},
		{"malformed container cookie", nil, request(func(r *http.Request) {
			withoutCookie(container.Name)(r)
			r.AddCookie(&http.Cookie{Name: container.Name, Value: "not-a-container"})
		}, "target-session"), 400, "invalid_request", "none", "", 0},
		{"rate limited", func() { backend.rejectAt = backend.calls + 1 }, request(nil, "target-session"), 429, "rate_limited", "none", "", 0},
		{"rate unavailable", func() { backend.failAt = backend.calls + 1 }, request(nil, "target-session"), 503, "unavailable", "none", "", 0},
		{"container expires before selection", func() { armOnRead = true }, request(nil, "target-session"), 503, "unavailable", "none", "", 0},
		{"selected lifetime unprojectable", func() { rewound = true }, request(nil, "target-session"), 503, "unavailable", "committed", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readSet, readExpires, readErr = before, expires, nil
			result, nativeErr, selects = committed(), nil, 0
			armOnRead, armed, rewound, reads = false, false, false, 0
			backend.rejectAt, backend.failAt = -1, -1
			if tc.setup != nil {
				tc.setup()
			}
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, tc.r)
			retry := ""
			if tc.name == "rate limited" {
				retry = "2"
			}
			if got := w.Header().Get("Retry-After"); got != retry {
				t.Fatalf("Retry-After=%q, want %q", got, retry)
			}
			var body map[string]any
			if tc.name == "receipt for another actor" && strings.Contains(w.Body.String(), "commandID") {
				t.Fatalf("unbound receipt echoed the owner's command: %s", w.Body.String())
			}
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Code != tc.status || body["error"] != tc.code || body["commitOutcome"] != tc.commit ||
				body["sessionID"] != nil || body["cookieSlot"] != nil || w.Header().Get("Allow") != tc.allow || selects != tc.natives || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("status=%d selects=%d allow=%q body=%s", w.Code, selects, w.Header().Get("Allow"), w.Body.String())
			}
		})
	}
}

func ioNop(body string) *readCloser { return &readCloser{strings.NewReader(body)} }

type readCloser struct{ *strings.Reader }

func (*readCloser) Close() error { return nil }

func TestAccountSetSelectionOperationRefusesInvalidConfiguration(t *testing.T) {
	fixture := newFixture(t, session.CredentialCookie)
	scope := accountSetBrowserScope()
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: &transferDebit{}, Namespace: "account-set-config", Key: [32]byte{4}, Now: fixture.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	reads := 0
	base := sessionhttp.AccountSetSelectionConfig{
		Network: fixture.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience,
		BootstrapKey: accountSetBootstrapKey(t), Rate: rate, Now: fixture.config.Now, MaximumDuration: time.Second,
		ReadContainer: func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			reads++
			return session.SessionSet{}, time.Time{}, errors.New("unreachable")
		},
		SelectActive: func(context.Context, sessionhttp.AccountSetSelectionInput) (sessionhttp.AccountSetSelectionResult, error) {
			reads++
			return sessionhttp.AccountSetSelectionResult{}, errors.New("unreachable")
		},
	}
	if op, err := sessionhttp.NewAccountSetSelectionOperation(base); err != nil || op.Handler == nil {
		t.Fatal("the base configuration is invalid", err)
	}
	_, networkErr := identityhttp.NewNetworkResolver(identityhttp.NetworkConfig{})
	_, keyErr := sessionhttp.NewAccountSetBrowserCookieCodec(session.DigestKey{})
	probe, err := session.ParseSessionSetCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	_, audienceErr := probe.Digest(accountSetBootstrapKey(t), session.SessionSetScope{TenantID: "configuration", Origin: scope.Origin, ContainerID: "AQEBAQEBAQEBAQEBAQEBAQ"})
	if keyErr == nil || audienceErr == nil {
		t.Fatal("the probes for an invalid key or audience succeeded", keyErr, audienceErr)
	}
	for name, tc := range map[string]struct {
		edit func(*sessionhttp.AccountSetSelectionConfig)
		want error
	}{
		"no clock":          {func(c *sessionhttp.AccountSetSelectionConfig) { c.Now = nil }, identityhttp.ErrInvalidInput},
		"network":           {func(c *sessionhttp.AccountSetSelectionConfig) { c.Network = identityhttp.NetworkConfig{} }, networkErr},
		"noncanonical host": {func(c *sessionhttp.AccountSetSelectionConfig) { c.Origin = "https://TENANT.example" }, identityhttp.ErrInvalidInput},
		"bootstrap key":     {func(c *sessionhttp.AccountSetSelectionConfig) { c.BootstrapKey = session.DigestKey{} }, keyErr},
		"audience":          {func(c *sessionhttp.AccountSetSelectionConfig) { c.Audience = "" }, audienceErr},
		"duration":          {func(c *sessionhttp.AccountSetSelectionConfig) { c.MaximumDuration = 0 }, identityhttp.ErrInvalidInput},
	} {
		c := base
		tc.edit(&c)
		op, err := sessionhttp.NewAccountSetSelectionOperation(c)
		if op.Handler != nil || err == nil || !errors.Is(err, tc.want) && err.Error() != tc.want.Error() {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
	if reads != 0 {
		t.Fatal("construction read a container or selected a session")
	}
}
