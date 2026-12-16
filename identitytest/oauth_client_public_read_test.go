package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const oauthClientPublicReadID = "managed.AQEBAQEBAQEBAQEBAQEBAQ"

func oauthClientPublicReadRequest(t *testing.T, handler http.Handler) identitytest.OAuthClientPublicReadRequest {
	t.Helper()
	base := inventoryRequest(t, handler)
	return identitytest.OAuthClientPublicReadRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, ClientID: oauthClientPublicReadID}
}

func TestOAuthClientPublicReadOriginalCookieAndExactNativeSelection(t *testing.T) {
	var calls atomic.Int32
	const body = `{"client":{"client_id":"managed.AQEBAQEBAQEBAQEBAQEBAQ","public":false}}`
	req := oauthClientPublicReadRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertEmailAddressRead(t, r)
		if r.URL.Path != "/v1/oauth-server/client-get-public" || r.URL.RawQuery != "clientID="+oauthClientPublicReadID || len(r.URL.Query()) != 1 || r.URL.ForceQuery {
			t.Error("public client read changed the native exact ID or selected management authority")
		}
		_, _ = io.WriteString(w, body)
	}))
	response, err := identitytest.IdentitytestOAuthClientPublicRead(t, t.Context(), req)
	if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("public client read did not return its original verified response")
	}
	got, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(got) != body || calls.Load() != 1 || req.ClientID != oauthClientPublicReadID {
		t.Fatal("public client read changed original response custody or repeated the read")
	}
}

func TestOAuthClientPublicReadReturnsUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 302, 403, 404, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			const body = "original native response bytes"
			req := oauthClientPublicReadRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertEmailAddressRead(t, r)
				w.Header().Set("Location", "/never-follow")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
			}))
			ambient := &organizationCreateObservedJar{}
			req.Client.Jar = ambient
			response, err := identitytest.IdentitytestOAuthClientPublicRead(t, t.Context(), req)
			if err != nil || response == nil {
				t.Fatal("public client read reclassified a native HTTP result")
			}
			got, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(got) != body || response.StatusCode != status || response.Header.Get("Location") != "/never-follow" || len(response.Cookies()) != 1 || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
				t.Fatal("public client read followed a redirect, translated a response or adopted response cookies")
			}
			cookies, err := identitytest.IdentitytestCookies(t.Context(), identitytest.IdentitytestCookiesRequest{Session: *req.Session})
			origin, _ := url.Parse(req.Origin)
			if err != nil || len(cookies.Jar.Cookies(origin)) != 1 || cookies.Jar.Cookies(origin)[0].Value != "synthetic-inventory-original" {
				t.Fatal("public client read changed the borrowed original session")
			}
		})
	}
}

func TestOAuthClientPublicReadAnonymousDoesNotBorrowAmbientAuthority(t *testing.T) {
	var calls atomic.Int32
	req := oauthClientPublicReadRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/v1/oauth-server/client-get-public" || r.URL.Query().Get("clientID") != oauthClientPublicReadID || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("anonymous public client read borrowed credentials or changed the native selection")
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"authorization_denied"}`)
	}))
	req.Session = nil
	ambient := &organizationCreateObservedJar{}
	req.Client.Jar = ambient
	response, err := identitytest.IdentitytestOAuthClientPublicRead(t, t.Context(), req)
	if err != nil || response == nil {
		t.Fatal("anonymous read reclassified native denial")
	}
	got, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil || string(got) != `{"error":"authorization_denied"}` || response.StatusCode != http.StatusForbidden || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous read lost unchanged denial custody")
	}
}

func TestOAuthClientPublicReadRejectsInvalidLocalSelection(t *testing.T) {
	for _, id := range []string{"", "static-client", "managed.bad", "managed.AAAAAAAAAAAAAAAAAAAAAA", "managed.AQEBAQEBAQEBAQEBAQEBAQ ", "managed.AQEBAQEBAQEBAQEBAQEBAQ&owner=other"} {
		var calls atomic.Int32
		req := oauthClientPublicReadRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		req.ClientID = id
		response, err := identitytest.IdentitytestOAuthClientPublicRead(t, t.Context(), req)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 || strings.Contains(err.Error(), "managed.") {
			t.Fatal("invalid local client selection reached the network or disclosed selection data")
		}
	}
}

func TestOAuthClientPublicReadLifetimeAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOAuthClientPublicRead(t, ctx, identitytest.OAuthClientPublicReadRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("public client read lost original cancellation")
	}
	var response *http.Response
	t.Run("request owner", func(t *testing.T) {
		req := oauthClientPublicReadRequest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "native") }))
		var err error
		response, err = identitytest.IdentitytestOAuthClientPublicRead(t, context.Background(), req)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("public client read canceled the caller's unread response before handoff")
		}
		if _, bounded := response.Request.Context().Deadline(); !bounded {
			t.Fatal("public client read left response IO unbounded")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("public client read cleanup did not cancel its owned response")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("public client read cleanup did not close its response")
	}
}

func TestOAuthClientPublicReadRequestRedactsCustody(t *testing.T) {
	req := identitytest.OAuthClientPublicReadRequest{Origin: "private-origin", ClientID: "private-selection", Session: new(identitytest.SessionFixture)}
	for _, printed := range []string{fmt.Sprint(req), fmt.Sprintf("%+v", req), fmt.Sprintf("%#v", req)} {
		if strings.Contains(printed, "private") || !strings.Contains(printed, "REDACTED") {
			t.Fatal("public client request formatting exposed custody")
		}
	}
	if data, err := json.Marshal(req); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("public client request allowed implicit JSON export")
	}
	if data, err := req.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("public client request allowed implicit text export")
	}
}
