package oauth_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

// oauth2ExchangeFixture is one provider against a controlled TLS server and
// the borrowed custody one Exchange needs.
type oauth2ExchangeFixture struct {
	provider *oauth.OAuth2UserInfoProvider
	callback oauth.Callback
	verifier oauth.PKCEVerifier
	calls    *atomic.Int64
}

func newOAuth2ExchangeFixture(t *testing.T, handler http.HandlerFunc, edit func(*oauth.OAuth2UserInfoConfig)) oauth2ExchangeFixture {
	t.Helper()
	calls := new(atomic.Int64)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	c := oauth2SecurityConfig(server.URL)
	c.HTTPClient = server.Client()
	c.MaxResponseBytes = 1024
	if edit != nil {
		edit(&c)
	}
	p, err := oauth.NewOAuth2UserInfoProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	callback := oauth2SecurityCallback(t, p.OAuth2Profile())
	t.Cleanup(callback.Destroy)
	verifier, err := oauth.NewPKCEVerifier([]byte(strings.Repeat("v", 64)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Destroy)
	return oauth2ExchangeFixture{provider: p, callback: callback, verifier: verifier, calls: calls}
}

func (f oauth2ExchangeFixture) exchange(t *testing.T, ctx context.Context) (oauth.ExchangeResult, error) {
	t.Helper()
	input, _ := f.callback.Input()
	return f.provider.Exchange(ctx, input, f.verifier, "")
}

func oauth2Kind(err error) oauth.ErrorKind {
	var failure *oauth.Error
	if !errors.As(err, &failure) {
		return ""
	}
	return failure.Kind()
}

func oauth2TokenThenUser(token, user string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth/token" {
			fmt.Fprint(w, token)
			return
		}
		fmt.Fprint(w, user)
	}
}

const oauth2ValidToken = `{"access_token":"test-only-access-token","token_type":"Bearer","expires_in":60,"scope":"read_user"}`

// A nil provider answers every accessor with its zero value and closes
// without effect; the configuration refuses text serialization.
func TestOAuth2UserInfoNilProviderAndTextRefusal(t *testing.T) {
	var p *oauth.OAuth2UserInfoProvider
	if p.ID() != "" || p.OAuth2TokenPolicy() != "" || p.Profile().ID != "" || p.OAuth2Profile().Profile.ID != "" {
		t.Fatal("a nil provider reported configuration")
	}
	p.Close()
	if raw, err := (oauth.OAuth2UserInfoConfig{}).MarshalText(); err == nil || raw != nil {
		t.Fatal("configuration serialized as text")
	}
}

// A transport that bypasses TLS verification is refused at construction.
func TestOAuth2UserInfoRefusesAnInsecureTransport(t *testing.T) {
	c := oauth2SecurityConfig("https://gitlab.example")
	c.HTTPClient = &http.Client{Transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }}}
	if p, err := oauth.NewOAuth2UserInfoProvider(c); err == nil || p != nil {
		t.Fatal("a TLS-bypassing transport was admitted")
	}
}

// Cancellation before authorization is Unavailable, not a rendered URL.
func TestOAuth2UserInfoAuthorizationHonoursCancellation(t *testing.T) {
	p, err := oauth.NewOAuth2UserInfoProvider(oauth2SecurityConfig("https://gitlab.example"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	state := strings.Repeat("A", 43)
	if out, err := p.Authorization(ctx, oauth.AuthorizationParameters{State: state, PKCEChallenge: state}); oauth2Kind(err) != oauth.Unavailable || out.URL() != "" {
		t.Fatal("a cancelled authorization was rendered", err)
	}
}

// Exchange refuses before any request when the context is cancelled, the
// provider is closed or the code exceeds the profile bound.
func TestOAuth2UserInfoExchangeRefusesBeforeSending(t *testing.T) {
	t.Run("cancelled", func(t *testing.T) {
		f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(oauth2ValidToken, `{"id":42}`), nil)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := f.exchange(t, ctx); oauth2Kind(err) != oauth.Unavailable || f.calls.Load() != 0 {
			t.Fatal("a cancelled exchange was sent", err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(oauth2ValidToken, `{"id":42}`), nil)
		f.provider.Close()
		if _, err := f.exchange(t, t.Context()); oauth2Kind(err) != oauth.InvalidInput || f.calls.Load() != 0 {
			t.Fatal("a closed provider exchanged", err)
		}
	})
	t.Run("code over the bound", func(t *testing.T) {
		// The callback was parsed under a wider profile; this provider's own
		// bound still refuses the code before any request.
		f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(oauth2ValidToken, `{"id":42}`), nil)
		narrow := oauth2SecurityConfig(f.provider.Profile().Issuer)
		narrow.MaxCodeBytes = 4
		p, err := oauth.NewOAuth2UserInfoProvider(narrow)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		input, _ := f.callback.Input()
		if _, err := p.Exchange(t.Context(), input, f.verifier, ""); oauth2Kind(err) != oauth.InvalidInput || f.calls.Load() != 0 {
			t.Fatal("an oversized code was exchanged", err)
		}
	})
}

// A borrowed callback that is already spent cannot be exchanged.
func TestOAuth2UserInfoExchangeRefusesSpentCustody(t *testing.T) {
	f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(oauth2ValidToken, `{"id":42}`), nil)
	f.callback.Destroy()
	if _, err := f.exchange(t, t.Context()); oauth2Kind(err) != oauth.InvalidInput || f.calls.Load() != 0 {
		t.Fatal("destroyed callback custody was exchanged", err)
	}
}

// Ambiguous token and UserInfo transport outcomes stay Unknown, without a
// retry or an identity.
func TestOAuth2UserInfoAmbiguousTransportIsUnknown(t *testing.T) {
	t.Run("token response over the bound", func(t *testing.T) {
		f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(strings.Repeat("x", 1025), `{"id":42}`), nil)
		if out, err := f.exchange(t, t.Context()); oauth2Kind(err) != oauth.Unknown || out.Identity.Subject() != "" || f.calls.Load() != 1 {
			t.Fatal("an oversized token response was not Unknown", err)
		}
	})
	t.Run("token connection dropped", func(t *testing.T) {
		f := newOAuth2ExchangeFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			dropConnection(w)
		}, nil)
		if _, err := f.exchange(t, t.Context()); oauth2Kind(err) != oauth.Unknown || f.calls.Load() != 1 {
			t.Fatal("a dropped token connection was not Unknown", err)
		}
	})
	t.Run("userinfo connection dropped", func(t *testing.T) {
		f := newOAuth2ExchangeFixture(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/oauth/token" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, oauth2ValidToken)
				return
			}
			dropConnection(w)
		}, nil)
		if _, err := f.exchange(t, t.Context()); oauth2Kind(err) != oauth.Unknown || f.calls.Load() != 2 {
			t.Fatal("a dropped UserInfo connection was not Unknown", err)
		}
	})
}

// oauth2Clock points reads at fixed instants in order, repeating the last.
type oauth2SequenceClock struct {
	points []time.Time
	reads  atomic.Int32
}

func (c *oauth2SequenceClock) Now() time.Time {
	i := int(c.reads.Add(1)) - 1
	if i >= len(c.points) {
		i = len(c.points) - 1
	}
	return c.points[i]
}

// A clock without a receipt time is Unknown, and one that moves backwards
// between receipt and observation is a refused proof; neither reaches
// UserInfo.
func TestOAuth2UserInfoExchangeRefusesAnUnusableClock(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		points []time.Time
		want   oauth.ErrorKind
	}{
		{"zero receipt", []time.Time{{}}, oauth.Unknown},
		{"observation before receipt", []time.Time{now, now.Add(-time.Second)}, oauth.InvalidProof},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &oauth2SequenceClock{points: tc.points}
			f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(oauth2ValidToken, `{"id":42}`), func(c *oauth.OAuth2UserInfoConfig) { c.Clock = clock })
			if out, err := f.exchange(t, t.Context()); oauth2Kind(err) != tc.want || out.Identity.Subject() != "" || f.calls.Load() != 1 {
				t.Fatal("an unusable clock was not refused before UserInfo", err)
			}
		})
	}
}

// A fault after the token request was attempted (here a proxy selector that
// panics inside the borrowed custody) is Unknown: the code may have been
// sent, so it is never reported as unsent.
func TestOAuth2UserInfoFaultAfterAttemptIsUnknown(t *testing.T) {
	f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(oauth2ValidToken, `{"id":42}`), func(c *oauth.OAuth2UserInfoConfig) {
		transport := c.HTTPClient.Transport.(*http.Transport).Clone()
		transport.Proxy = func(*http.Request) (*url.URL, error) { panic("controlled proxy fault") }
		c.HTTPClient = &http.Client{Transport: transport}
	})
	if out, err := f.exchange(t, t.Context()); oauth2Kind(err) != oauth.Unknown || out.Identity.Subject() != "" || f.calls.Load() != 0 {
		t.Fatal("a fault after the attempt was not Unknown", err)
	}
}

// dropConnection closes the response's connection without answering, so
// the client observes a connection lost after sending.
func dropConnection(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	_ = conn.Close()
}
