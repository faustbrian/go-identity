package passkeyhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
	webauthn "github.com/faustbrian/go-webauthn"
)

// discoverableOptionsStore persists only the original creation for the
// discoverable owner, like deletionOptionsStore does for identified ceremonies.
type discoverableOptionsStore struct {
	webauthn.DiscoverableStore
	now time.Time
}

func (s discoverableOptionsStore) CreateCeremony(ctx context.Context, creation webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	record, challenge, err := creation.Generate(ctx, s.now)
	return record, challenge, identity.CommitOutcomeCommitted, err
}

// protocolAssertion generates genuine assertion options through the public
// WebAuthn owner for the given ceremony context, on tenant-a and the fixture
// origin.
func protocolAssertion(t *testing.T, now time.Time, ceremony webauthn.CeremonyContext) webauthn.AssertionOptions {
	t.Helper()
	return protocolAssertionFor(t, now, ceremony, "https://tenant.example")
}

// protocolAssertionFor generates genuine assertion options for the ceremony
// context's tenant and the given relying-party origin, so a row can vary the
// tenant or origin alone.
func protocolAssertionFor(t *testing.T, now time.Time, ceremony webauthn.CeremonyContext, origin string) webauthn.AssertionOptions {
	t.Helper()
	return protocolAssertionAllowing(t, now, ceremony, origin, [][]byte{{6}})
}

// protocolAssertionAllowing generates genuine identified assertion options
// with the given allowed credential list.
func protocolAssertionAllowing(t *testing.T, now time.Time, ceremony webauthn.CeremonyContext, origin string, allowed [][]byte) webauthn.AssertionOptions {
	t.Helper()
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	config := webauthn.Config{TenantID: ceremony.TenantID, RelyingParty: webauthn.RelyingParty{ID: "tenant.example", Name: "Example", Origins: []string{origin}, Version: 1}, ChallengeKey: key, MaximumDuration: time.Second}
	if ceremony.UserID == "" {
		// Usernameless signin uses the discoverable owner: no user handle or
		// allowlist is known before the browser selects a resident key.
		discoverable, err := webauthn.NewDiscoverable(config, webauthn.Dependencies{Store: discoverableOptionsStore{now: now}})
		if err != nil {
			t.Fatal(err)
		}
		options, err := discoverable.BeginDiscoverableAssertion(t.Context(), webauthn.BeginDiscoverableAssertionRequest{Context: ceremony, Origin: origin})
		if err != nil {
			t.Fatal(err)
		}
		return options
	}
	protocol, err := webauthn.New(config, webauthn.Dependencies{Store: deletionOptionsStore{now: now}})
	if err != nil {
		t.Fatal(err)
	}
	options, err := protocol.BeginAssertion(t.Context(), webauthn.BeginAssertionRequest{Context: ceremony, Origin: origin, AllowedCredentials: allowed, UserHandle: bytes.Repeat([]byte{5}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return options
}

func sessionUpdateOptionsReceipt(t *testing.T, id identity.CommandID) identity.CommandResult {
	t.Helper()
	receipt := updateObservation(t, identity.CommitOutcomeCommitted).Receipt
	receipt.Binding.CommandID = id
	receipt.Binding.RecordID = string(id)
	receipt.Binding.SchemaID = "identity.passkey.update.options-v1"
	receipt.Feature.Operation.SchemaID = receipt.Binding.SchemaID
	receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 0, 1
	if err := receipt.Validate(); err != nil {
		t.Fatal("invalid receipt fixture", err)
	}
	return receipt
}

func TestSessionUpdateHandlerRefusesEveryInvalidConfiguration(t *testing.T) {
	base, _, _, _, _, _ := sessionUpdateFixture(t)
	sixteen := base
	sixteen.CSRFKeys = distinctCSRFKeys(t, 16)
	if _, err := NewSessionUpdateHandler(sixteen); err != nil {
		t.Fatal("sixteen distinct keys were refused", err)
	}
	for name, mutate := range map[string]func(*SessionUpdateConfig){
		"no sessions":           func(c *SessionUpdateConfig) { c.Sessions = nil },
		"no service":            func(c *SessionUpdateConfig) { c.Service = nil },
		"no rate":               func(c *SessionUpdateConfig) { c.Rate = nil },
		"no clock":              func(c *SessionUpdateConfig) { c.Now = nil },
		"no policy revision":    func(c *SessionUpdateConfig) { c.PolicyRevision = 0 },
		"no audience":           func(c *SessionUpdateConfig) { c.Audience = "" },
		"duration too short":    func(c *SessionUpdateConfig) { c.MaximumDuration = time.Millisecond - 1 },
		"duration too long":     func(c *SessionUpdateConfig) { c.MaximumDuration = 30*time.Second + 1 },
		"no csrf keys":          func(c *SessionUpdateConfig) { c.CSRFKeys = nil },
		"too many csrf keys":    func(c *SessionUpdateConfig) { c.CSRFKeys = distinctCSRFKeys(t, 17) },
		"zero csrf key version": func(c *SessionUpdateConfig) { c.CSRFKeys = append(distinctCSRFKeys(t, 1), session.CSRFKey{}) },
		"duplicate csrf key":    func(c *SessionUpdateConfig) { c.CSRFKeys = append(distinctCSRFKeys(t, 2), distinctCSRFKeys(t, 1)...) },
		"invalid network":       func(c *SessionUpdateConfig) { c.Network = identityhttp.NetworkConfig{} },
		"invalid origin":        func(c *SessionUpdateConfig) { c.Origin = "" },
		"invalid cookie":        func(c *SessionUpdateConfig) { c.SessionCookie = session.CookiePolicy{} },
	} {
		c := base
		mutate(&c)
		if h, err := NewSessionUpdateHandler(c); h != nil || err == nil {
			t.Fatal("an invalid session update configuration was accepted", name)
		}
	}
}

// Session update reaches the native owner only with a parseable current
// session for this audience that stays fresh through admission and delivery.
func TestSessionUpdateRefusesEveryForeignRequest(t *testing.T) {
	unknown, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	unknownWire, _ := unknown.Reveal()
	for name, tc := range map[string]struct {
		config  func(*SessionUpdateConfig)
		request func(*http.Request)
		status  int
	}{
		"malformed token":      {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session=short") }, status: 400},
		"unknown session":      {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session="+unknownWire) }, status: 401},
		"lapsed session":       {config: func(c *SessionUpdateConfig) { c.Now = steppedClock(c.Now(), 0) }, status: 503},
		"other audience":       {config: func(c *SessionUpdateConfig) { c.Audience = "other-audience" }, status: 503},
		"lapsed before admit":  {config: func(c *SessionUpdateConfig) { c.Now = steppedClock(c.Now(), 1) }, status: 503},
		"lapsed before handle": {config: func(c *SessionUpdateConfig) { c.Now = steppedClock(c.Now(), 2) }, status: 503},
	} {
		for _, wire := range []string{sessionUpdateOptionsWire, sessionUpdateCompleteWire} {
			t.Run(name, func(t *testing.T) {
				c, owner, _, _, cookie, csrf := sessionUpdateFixture(t)
				if tc.config != nil {
					tc.config(&c)
				}
				h, err := NewSessionUpdateHandler(c)
				if err != nil {
					t.Fatal(err)
				}
				r := updateRequest(wire, cookie, csrf)
				if tc.request != nil {
					tc.request(r)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status || owner.options != 0 || owner.completions != 0 {
					t.Fatal("a foreign session update reached the native owner", w.Code, owner.options, owner.completions, w.Body.String())
				}
			})
		}
	}
}

// A completed update is delivered only with the exact renamed credential at
// the next version.
func TestSessionUpdateDeliversOnlyTheRenamedCredential(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*passkey.CredentialMetadata)
		status int
	}{
		"renamed":          {nil, 200},
		"other credential": {func(m *passkey.CredentialMetadata) { m.ReferenceID = "AAAAAAAAAAAAAAAAAAAABA" }, 503},
		"other version":    {func(m *passkey.CredentialMetadata) { m.Version = 3 }, 503},
		"inactive":         {func(m *passkey.CredentialMetadata) { m.State = "disabled" }, 503},
		"other label":      {func(m *passkey.CredentialMetadata) { m.Label = "Other key" }, 503},
		"no creation time": {func(m *passkey.CredentialMetadata) { m.CreatedAt = time.Time{} }, 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, _, cookie, csrf := sessionUpdateFixture(t)
			out := updateObservation(t, identity.CommitOutcomeCommitted)
			out.Receipt.Binding.SchemaID = "identity.passkey.update.assertion-v1"
			out.Receipt.Feature.Operation.SchemaID = out.Receipt.Binding.SchemaID
			used := c.Now().Add(-30 * time.Second)
			out.Credential = &passkey.CredentialMetadata{ReferenceID: "AAAAAAAAAAAAAAAAAAAAAg", Version: 2, State: "active", Label: "Personal key", AAGUID: [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 10, 11, 12, 13, 14, 15, 16}, BackupEligible: false, BackupState: true, CreatedAt: c.Now().Add(-time.Minute), LastUsedAt: &used}
			if tc.mutate != nil {
				tc.mutate(out.Credential)
			}
			owner.result = &out
			h, err := NewSessionUpdateHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, updateRequest(sessionUpdateCompleteWire, cookie, csrf))
			if w.Code != tc.status || owner.completions != 1 {
				t.Fatal("session update delivered the wrong credential", w.Code, w.Body.String())
			}
			if tc.status != http.StatusOK {
				return
			}
			var body struct {
				CommandID     identity.CommandID  `json:"commandID"`
				CommitOutcome string              `json:"commitOutcome"`
				Replayed      bool                `json:"replayed"`
				Credential    *CredentialMetadata `json:"credential"`
			}
			native := out.Credential
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Credential == nil || body.CommandID != out.CommandID || body.CommitOutcome != "committed" || body.Replayed {
				t.Fatal("the renamed credential was not delivered", w.Body.String())
			}
			got := *body.Credential
			if got.ReferenceID != native.ReferenceID || got.Version != native.Version || got.State != native.State || got.Label != native.Label || got.AAGUID != native.AAGUID || got.BackupEligible != native.BackupEligible || got.BackupState != native.BackupState || !got.CreatedAt.Equal(native.CreatedAt) || got.LastUsedAt == nil || !got.LastUsedAt.Equal(*native.LastUsedAt) {
				t.Fatal("a delivered credential field differs from the native one", got, *native)
			}
		})
	}
}

// Fresh options are delivered only for a genuine ceremony bound to this
// command, tenant, user and origin; a replay never carries a ceremony.
func TestSessionUpdateOptionsDeliversOnlyTheOriginalCeremony(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAABA")
	for name, tc := range map[string]struct {
		replayed    bool
		uncommitted bool
		origin      string
		context     *webauthn.CeremonyContext
		err         error
		status      int
	}{
		"fresh original":         {context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, status: 200},
		"replay with ceremony":   {replayed: true, context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, status: 503},
		"fresh without ceremony": {status: 503},
		"uncommitted":            {replayed: true, uncommitted: true, status: 503},
		"other tenant":           {context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-b", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, status: 503},
		"other origin":           {origin: "https://login.tenant.example", context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, status: 503},
		"other user":             {context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-b", ActorID: "user-b", CorrelationID: "original"}, status: 503},
		"other command":          {context: &webauthn.CeremonyContext{CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, status: 503},
		"native failure":         {err: errors.New("synthetic"), status: 503},
		"committed with error":   {context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, err: identity.ForbiddenError{}, status: 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, _, cookie, csrf := sessionUpdateFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			receipt := sessionUpdateOptionsReceipt(t, id)
			if tc.uncommitted {
				receipt.Outcome, receipt.AuditEventID, receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = identity.CommitOutcomeNotCommitted, "", 0, 0
				if err := receipt.Validate(); err != nil {
					t.Fatal("invalid uncommitted receipt", err)
				}
			}
			result := passkey.KeyedAssertionOptionsResult{CommandID: id, Receipt: receipt, Replayed: tc.replayed}
			if tc.context != nil {
				origin := "https://tenant.example"
				if tc.origin != "" {
					origin = tc.origin
				}
				result.Options = protocolAssertionFor(t, now, *tc.context, origin)
			}
			owner.optionsResult, owner.err = &result, tc.err
			h, err := NewSessionUpdateHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, updateRequest(sessionUpdateOptionsWire, cookie, csrf))
			var out optionsResponse
			if w.Code != tc.status || owner.options != 1 {
				t.Fatal("session update options delivered the wrong outcome", w.Code, w.Body.String())
			}
			if tc.status == 200 && (json.Unmarshal(w.Body.Bytes(), &out) != nil || out.CommandID != id || out.Replayed || len(out.Options) == 0) {
				t.Fatal("fresh options were not delivered", w.Body.String())
			}
		})
	}
}
