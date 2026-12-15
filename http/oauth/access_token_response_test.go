package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

type accessTokenResponseClock struct{ now time.Time }

func (c *accessTokenResponseClock) Now() time.Time { return c.now }

func accessTokenResponseFixture(t *testing.T, scopes []string) (oauth.AccessTokenResult, *accessTokenResponseClock) {
	t.Helper()
	clock := &accessTokenResponseClock{now: time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)}
	selection, err := oauth.NewScopeSet(scopes)
	if err != nil {
		t.Fatal(err)
	}
	result, err := oauth.NewAccessTokenResult([]byte("synthetic-access-value"), clock.now.Add(time.Minute), selection, identity.CommitOutcomeCommitted, clock)
	if err != nil {
		t.Fatal(err)
	}
	return result, clock
}

func assertAccessTokenResponseDestroyed(t *testing.T, result oauth.AccessTokenResult) {
	t.Helper()
	called := false
	err := result.Use(context.Background(), func(context.Context, oauth.AccessTokenBytes) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatal("response retained a usable access credential")
	}
}

func TestAccessTokenResponseExplicitlyEncodesOnlyAccessAndOriginalMetadata(t *testing.T) {
	for _, scopes := range [][]string{{"profile", "email"}, {}} {
		result, _ := accessTokenResponseFixture(t, scopes)
		response := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/v1/account/access-token", nil)
		if started, err := writeAccessTokenResponse(response, r, result); err != nil || !started {
			t.Fatal("valid response rejected")
		}
		var body map[string]json.RawMessage
		if json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body) != 4 {
			t.Fatal("response was not the closed four-field result")
		}
		var token, completion string
		var expiry time.Time
		var gotScopes []string
		if json.Unmarshal(body["accessToken"], &token) != nil || token != "synthetic-access-value" ||
			json.Unmarshal(body["expiresAt"], &expiry) != nil || !expiry.Equal(result.ExpiresAt()) ||
			json.Unmarshal(body["scopes"], &gotScopes) != nil || gotScopes == nil || !slices.Equal(gotScopes, result.Scopes()) ||
			json.Unmarshal(body["completion"], &completion) != nil || completion != "committed" {
			t.Fatal("access credential or original metadata was changed")
		}
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" || len(response.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("response boundary headers were not preserved")
		}
		assertAccessTokenResponseDestroyed(t, result)
	}
}

func TestAccessTokenResponseRejectsUnusableResultWithoutPartialSuccess(t *testing.T) {
	for _, state := range []string{"zero", "destroyed", "expired", "cancelled"} {
		t.Run(state, func(t *testing.T) {
			result, clock := accessTokenResponseFixture(t, []string{"email"})
			t.Cleanup(result.Destroy)
			r := httptest.NewRequest("POST", "/v1/account/access-token", nil)
			switch state {
			case "zero":
				result.Destroy()
				result = oauth.AccessTokenResult{}
			case "destroyed":
				result.Destroy()
			case "expired":
				clock.now = result.ExpiresAt()
			case "cancelled":
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			response := &accessTokenFailingWriter{header: make(http.Header)}
			started, err := writeAccessTokenResponse(response, r, result)
			if started || !errors.Is(err, identityhttp.ErrUnavailable) || response.status != 0 || response.writes != 0 || response.Header().Get("Content-Type") != "" {
				t.Fatal("unusable result emitted partial success or an unexpected error")
			}
			if response.Header().Get("Cache-Control") != "no-store" || len(response.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("failure lacked no-store or emitted a cookie")
			}
			assertAccessTokenResponseDestroyed(t, result)
		})
	}
}

type accessTokenFailingWriter struct {
	header http.Header
	status int
	writes int
	short  bool
}

func (w *accessTokenFailingWriter) Header() http.Header {
	return w.header
}

func (w *accessTokenFailingWriter) WriteHeader(status int) {
	w.status = status
}

func (w *accessTokenFailingWriter) Write(body []byte) (int, error) {
	w.writes++
	if w.short {
		return len(body) - 1, nil
	}
	return 0, errors.New("synthetic writer failure")
}

func TestAccessTokenResponseWriteFailureStillDestroysOwnedResult(t *testing.T) {
	for _, short := range []bool{false, true} {
		result, _ := accessTokenResponseFixture(t, []string{"email"})
		response := &accessTokenFailingWriter{header: make(http.Header), short: short}
		started, err := writeAccessTokenResponse(response, httptest.NewRequest("POST", "/v1/account/access-token", nil), result)
		if !started || response.status != http.StatusOK || response.writes != 1 || !errors.Is(err, identityhttp.ErrUnavailable) || err.Error() != identityhttp.ErrUnavailable.Error() {
			t.Fatal("write failure lost response commitment, exposed diagnostics or was accepted")
		}
		assertAccessTokenResponseDestroyed(t, result)
	}
}
