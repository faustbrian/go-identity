package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestGetHandlerRefusesInvalidSelections(t *testing.T) {
	middleware := []identityhttp.MiddlewareDescriptor{{Owner: "identity/session", Middleware: identityhttp.Middleware{Name: "observe", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler { return next }}}}
	for name, tc := range map[string]struct {
		build func(t *testing.T) (http.Handler, error)
	}{
		"transfer with middleware": {func(t *testing.T) (http.Handler, error) {
			f := newTransferredGetFixture(t)
			return sessionhttp.NewGetHandlerWithMiddleware(f.config, middleware)
		}},
		"transfer over bearer": {func(t *testing.T) (http.Handler, error) {
			f := newTransferredGetFixture(t)
			f.config.Transport = session.CredentialBearer
			return sessionhttp.NewGetHandler(f.config)
		}},
		"transfer on the account-set origin": {func(t *testing.T) (http.Handler, error) {
			f := newTransferredGetFixture(t)
			f.config.AccountSet = &sessionhttp.GetAccountSetSelection{Origin: "https://target.example", Audience: accountSetBrowserScope().Audience, BootstrapKey: accountSetBootstrapKey(t),
				ReadContainer: func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error) {
					return session.SessionSet{}, time.Time{}, errors.New("unreachable")
				}}
			return sessionhttp.NewGetHandler(f.config)
		}},
		"account set without a reader": {func(t *testing.T) (http.Handler, error) {
			f := newFixture(t, session.CredentialCookie)
			f.config.AccountSet = &sessionhttp.GetAccountSetSelection{Origin: "https://tenant.example", Audience: accountSetBrowserScope().Audience, BootstrapKey: accountSetBootstrapKey(t)}
			return sessionhttp.NewGetHandler(f.config)
		}},
		"unattributed middleware": {func(t *testing.T) (http.Handler, error) {
			f := newFixture(t, session.CredentialCookie)
			return sessionhttp.NewGetHandlerWithMiddleware(f.config, []identityhttp.MiddlewareDescriptor{{}})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if h, err := tc.build(t); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an invalid selection constructed a handler", err)
			}
		})
	}
}

func TestGetHTTPRefusesEachMalformedRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*http.Request)
		status int
		code   string
	}{
		{"foreign path", func(r *http.Request) { r.URL.Path = "/v1/session/get-other" }, http.StatusNotFound, "not_found"},
		{"unparsable peer", func(r *http.Request) { r.RemoteAddr = "not-an-address" }, http.StatusServiceUnavailable, "unavailable"},
		{"public realm", func(r *http.Request) { r.Host = "public.example" }, http.StatusMisdirectedRequest, "misdirected_request"},
		{"malformed cookie", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			f.config.Network.PublicHosts = []string{"public.example"}
			r := request(f, true)
			tc.edit(r)
			w := serve(t, f, r)
			if w.Code != tc.status || w.Body.String() != `{"error":"`+tc.code+`"}`+"\n" {
				t.Fatalf("status=%d body=%s", w.Code, w.Body)
			}
		})
	}
}

// The handler checks the read at its first clock reading and projects the
// lifetime at its second; a clock an hour behind the session's stamps by
// then makes the lifetime unprojectable, and the read answers unavailable.
func TestGetHTTPRefusesAnUnprojectableLifetime(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	base := f.config.Now
	armed, reads := false, 0
	f.config.Now = func() time.Time {
		if armed {
			reads++
			if reads >= 2 {
				return base().Add(-time.Hour)
			}
		}
		return base()
	}
	rewind := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			armed = true
			next.ServeHTTP(w, r)
		})
	}
	h, err := sessionhttp.NewGetHandlerWithMiddleware(f.config, []identityhttp.MiddlewareDescriptor{{Owner: "identity/session", Middleware: identityhttp.Middleware{Name: "rewind", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: rewind}}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(f, true))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || reads != 2 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
}

func TestGetHTTPGuestReadFailures(t *testing.T) {
	t.Run("guest owner unavailable", func(t *testing.T) {
		g := newGuestReadFixture(t)
		key, err := session.NewDigestKey(1, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		failing, err := session.NewAnonymousSessionService(reader(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
			return session.SessionObservation{}, errors.New("private guest store diagnostic")
		}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: clock(g.base.config.Now), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
		if err != nil {
			t.Fatal(err)
		}
		g.base.config.Anonymous.Sessions = failing
		w := serve(t, g.base, g.request())
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
	})
	t.Run("guest read past its validity", func(t *testing.T) {
		g := newGuestReadFixture(t)
		owner := g.base.config.Now
		g.base.config.Now = func() time.Time { return owner().Add(time.Minute) }
		w := serve(t, g.base, g.request())
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || g.reads.Load() != 1 {
			t.Fatalf("status=%d body=%s reads=%d", w.Code, w.Body, g.reads.Load())
		}
	})
}

// failingBodyWriter records the committed status and fails every body write.
type failingBodyWriter struct {
	header http.Header
	status int
	writes int
}

func (w *failingBodyWriter) Header() http.Header { return w.header }
func (w *failingBodyWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *failingBodyWriter) Write([]byte) (int, error) {
	w.writes++
	return 0, errors.New("private transport failure")
}

// expiringAtCommit arms a clock before the handler; from its third reading,
// the delivery check at commit, the read is past its validity.
func expiringAtCommit(f *fixture) identityhttp.MiddlewareDescriptor {
	base := f.config.Now
	armed, reads := false, 0
	f.config.Now = func() time.Time {
		if armed {
			reads++
			if reads >= 3 {
				return base().Add(time.Minute)
			}
		}
		return base()
	}
	return identityhttp.MiddlewareDescriptor{Owner: "identity/session", Middleware: identityhttp.Middleware{Name: "arm", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			armed = true
			next.ServeHTTP(w, r)
		})
	}}}
}

func TestGetHTTPRefusedDeliveryFailuresAtTheWriter(t *testing.T) {
	t.Run("fallback body write fails", func(t *testing.T) {
		f := newFixture(t, session.CredentialCookie)
		h, err := sessionhttp.NewGetHandlerWithMiddleware(f.config, []identityhttp.MiddlewareDescriptor{expiringAtCommit(f)})
		if err != nil {
			t.Fatal(err)
		}
		w := &failingBodyWriter{header: http.Header{}}
		h.ServeHTTP(w, request(f, true))
		if w.status != http.StatusServiceUnavailable || w.writes != 1 || w.header.Get("Cache-Control") != "no-store" || w.header.Get("Set-Cookie") != "" {
			t.Fatalf("status=%d writes=%d header=%v", w.status, w.writes, w.header)
		}
	})
}

// The handler, not the consumer's reader, enforces the request tenant: a
// read-only reader that returns another tenant's session is refused.
func TestGetHTTPRefusesAReaderSessionFromAnotherTenant(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	f.config.Network.TenantHosts = append(f.config.Network.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "tenant-b"})
	reads := 0
	sessions := f.config.Sessions
	f.config.ReadOnly = getSession(func(ctx context.Context, r session.GetRequest) (session.GetResult, error) {
		reads++
		return sessions.Get(ctx, session.GetRequest{TenantID: "tenant-a", Credential: r.Credential})
	})
	r := request(f, true)
	r.Host = "other.example"
	w := serve(t, f, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || reads != 1 {
		t.Fatalf("a tenant-a session answered a tenant-b read: status=%d body=%s reads=%d", w.Code, w.Body, reads)
	}
}

// Guest admission enforces the request tenant itself: a guest reader that
// answers with another tenant's recognized session is refused.
func TestGetGuestAdmissionRefusesAGuestFromAnotherTenant(t *testing.T) {
	g := newGuestReadFixture(t)
	network := g.base.config.Network
	network.TenantHosts = append(network.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "tenant-b"})
	token, err := session.ParseToken(g.wire)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	guests := guestReader(func(ctx context.Context, r session.GetRequest) (session.AnonymousGetResult, error) {
		reads++
		return g.base.config.Anonymous.Sessions.Get(ctx, session.GetRequest{TenantID: "tenant-a", Credential: r.Credential})
	})
	same := request(g.base, false)
	if recognized, err := sessionhttp.AuthenticateGuest(same, network, credential, guests, g.base.config.Now); err != nil || !recognized {
		t.Fatal("the guest was not recognized on its own tenant", err)
	}
	other := request(g.base, false)
	other.Host = "other.example"
	if _, err := sessionhttp.AuthenticateGuest(other, network, credential, guests, g.base.config.Now); !errors.Is(err, identityhttp.ErrUnavailable) || reads != 2 {
		t.Fatalf("a tenant-a guest was admitted for tenant-b: err=%v reads=%d", err, reads)
	}
}

type guestReader func(context.Context, session.GetRequest) (session.AnonymousGetResult, error)

func (g guestReader) Get(ctx context.Context, r session.GetRequest) (session.AnonymousGetResult, error) {
	return g(ctx, r)
}
