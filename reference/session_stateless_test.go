package reference

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type statelessTestPrimary struct{ calls int }

func (s *statelessTestPrimary) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	s.calls++
	return session.SessionObservation{}, nil
}

func statelessSelectionFixture(t *testing.T) (StoreConfiguration, *session.SessionService, *statelessTestPrimary) {
	t.Helper()
	clock := clock.System{}
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	primary := &statelessTestPrimary{}
	reader, err := session.NewSessionService(primary, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-reference", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	public, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	primaryCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-test-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	offlineCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-test-offline", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "local-compatibility"
	selected := &SessionConfiguration{Stateless: &session.StatelessSessionConfig{
		Use: session.StatelessCompatibilityRead, Issuer: "test-issuer", Environment: "test",
		Cookie: offlineCookie, MaximumAge: time.Minute, MaximumCookieBytes: 3800,
		SigningKeyID: keyID, SigningKey: signer, Keys: []session.StatelessSessionKey{{ID: keyID, VerificationKey: public, WrappingKey: [32]byte{1}}},
	}}
	selected.Native.Cookie = primaryCookie
	selected.Native.Execution.Clock = clock
	selected.Native.Validation.Audience = "identity-reference"
	return StoreConfiguration{Session: selected}, reader, primary
}

func TestStatelessSessionSelectionReusesOnlyTheNativeCookieAuthority(t *testing.T) {
	for name, mutate := range map[string]func(*StoreConfiguration, *session.SessionService){
		"direct authority": func(c *StoreConfiguration, primary *session.SessionService) { c.Session.Stateless.Source = primary },
		"foreign audience": func(c *StoreConfiguration, _ *session.SessionService) { c.Session.Stateless.Audience = "unrelated" },
		"alternate clock":  func(c *StoreConfiguration, _ *session.SessionService) { c.Session.Stateless.Clock = clock.System{} },
		"same cookie": func(c *StoreConfiguration, _ *session.SessionService) {
			c.Session.Stateless.Cookie = c.Session.Native.Cookie
		},
		"missing primary cookie": func(c *StoreConfiguration, _ *session.SessionService) {
			c.Session.Native.Cookie = session.CookiePolicy{}
		},
		"same companion cookie": func(c *StoreConfiguration, _ *session.SessionService) {
			c.HTTPSession = &HTTPSessionConfiguration{Transport: session.CredentialCookie, CompanionCache: &HTTPSessionCookieCacheConfiguration{Cookie: c.Session.Stateless.Cookie}}
		},
		"active account selection": func(c *StoreConfiguration, _ *session.SessionService) {
			c.HTTPSession = &HTTPSessionConfiguration{Transport: session.CredentialCookie, AccountSessions: true}
		},
		"bearer transport": func(c *StoreConfiguration, _ *session.SessionService) {
			c.HTTPSession = &HTTPSessionConfiguration{Transport: session.CredentialBearer}
		},
		"native account sets": func(c *StoreConfiguration, _ *session.SessionService) {
			c.Session.AccountSets = &SessionAccountSetConfiguration{}
		},
		"not explicitly compatible": func(c *StoreConfiguration, _ *session.SessionService) { c.Session.Stateless.Use = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			config, reader, primary := statelessSelectionFixture(t)
			mutate(&config, reader)
			owner, err := composeStatelessSession(config, reader)
			var invalid identity.InvalidInputError
			if owner != nil || !errors.As(err, &invalid) || primary.calls != 0 {
				t.Fatal("unsafe stateless selection did not fail before native access", err)
			}
		})
	}
	config, reader, primary := statelessSelectionFixture(t)
	owner, err := composeStatelessSession(config, reader)
	if owner == nil || err != nil || primary.calls != 0 || config.Session.Stateless.Source != nil || config.Session.Stateless.Clock != nil || config.Session.Stateless.Audience != "" {
		t.Fatal("explicit selection failed to freeze native authority without IO", err)
	}
	config.Session.Stateless = nil
	if owner, err := composeStatelessSession(config, reader); owner != nil || err != nil {
		t.Fatal("unselected configuration installed stateless issuer", err)
	}
}

func TestStatelessSessionHandleRequiresReadyTenantAndLiveGraph(t *testing.T) {
	cfg, reader, primary := statelessSelectionFixture(t)
	codec, err := composeStatelessSession(cfg, reader)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	state := &storeState{lifetime: lifetime, features: &featureState{composed: true, timeout: time.Second, session: &sessionState{}}, tenants: map[string]*tenantRecovery{"selected": {}}}
	features := FeatureSet{state: state}
	if handle, err := features.StatelessSessions(); handle != nil || err == nil {
		t.Fatal("unselected graph exported a stateless issuer")
	}
	state.features.session.stateless = codec
	handle, err := features.StatelessSessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: "selected", Credential: credential}
	if cookie, err := handle.IssueCookie(t.Context(), request); cookie != (session.StatelessSessionCookie{}) || err == nil || primary.calls != 0 {
		t.Fatal("uninitialized graph reached the primary")
	}
	state.features.ready = true
	foreign := request
	foreign.TenantID = "other"
	if cookie, err := handle.IssueCookie(t.Context(), foreign); cookie != (session.StatelessSessionCookie{}) || err == nil || primary.calls != 0 || state.active != 0 {
		t.Fatal("issuer crossed the graph's tenant boundary or leaked admission")
	}
	if cookie, err := handle.IssueCookie(t.Context(), request); cookie != (session.StatelessSessionCookie{}) || !errors.Is(err, session.ErrUnauthenticated) || primary.calls != 1 || state.active != 0 {
		t.Fatal("selected issuer did not require a live primary result", err)
	}
	state.closed = true
	if cookie, err := handle.IssueCookie(t.Context(), request); cookie != (session.StatelessSessionCookie{}) || err == nil || primary.calls != 1 {
		t.Fatal("retained issuer bypassed graph closure")
	}
}
