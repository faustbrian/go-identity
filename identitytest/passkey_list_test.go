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
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestPasskeyListPreservesNativeOptionalPage(t *testing.T) {
	for _, test := range []struct {
		name  string
		limit uint32
		after string
		query string
	}{
		{name: "native default 100"},
		{name: "minimum limit", limit: 1, query: "limit=1"},
		{name: "exclusive continuation", after: "01ARZ3NDEKTSV4RRFFQ69G5FAV", query: "after=01ARZ3NDEKTSV4RRFFQ69G5FAV"},
		{name: "exact identifier bytes", limit: 2, after: "reference/Ü+?&=original", query: "after=" + url.QueryEscape("reference/Ü+?&=original") + "&limit=2"},
		{name: "maximum native shape", limit: 100, after: strings.Repeat("é", 64), query: "after=" + url.QueryEscape(strings.Repeat("é", 64)) + "&limit=100"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			const nativeBody = `{"credentials":[],"next":"native-next-reference"}`
			request := passkeyListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertEmailAddressRead(t, r)
				if r.URL.Path != "/v1/passkey/list" || r.URL.RawQuery != test.query || r.URL.Query().Get("after") != test.after || r.URL.ForceQuery {
					t.Error("passkey list changed native default omission or exact after/limit selection")
				}
				_, _ = io.WriteString(w, nativeBody)
			}))
			request.Limit, request.After = test.limit, test.after
			response, err := identitytest.IdentitytestPasskeyList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("finite native passkey page failed")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != nativeBody || calls.Load() != 1 || request.Limit != test.limit || request.After != test.after {
				t.Fatal("passkey list consumed a continuation or changed original page inputs")
			}
		})
	}
}

func TestIdentitytestPasskeyListReturnsUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 421, 429, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			const nativeBody = `{"native":"unparsed inventory result"}`
			request := passkeyListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertEmailAddressRead(t, r)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, nativeBody)
				case <-r.Context().Done():
				}
			}))
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestPasskeyList(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("passkey list consumed unavailable response body before handoff")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != nativeBody || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != request.Origin+"/v1/passkey/list" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("passkey list consumed, reconstructed or reclassified native response custody")
			}
			if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("passkey list followed a redirect or changed caller-owned client custody")
			}
			response, err = identitytest.IdentitytestPasskeyList(t, ctx, request)
			if err != nil || response == nil {
				t.Fatal("second passkey read lost the original cookie")
			}
			_ = response.Body.Close()
			if calls.Load() != 2 {
				t.Fatal("passkey list retried or followed pagination")
			}
		})
	}
}

func TestIdentitytestPasskeyListRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*identitytest.PasskeyListRequest)
	}{
		{"limit beyond maximum", func(r *identitytest.PasskeyListRequest) { r.Limit = 101 }},
		{"maximum uint32 limit", func(r *identitytest.PasskeyListRequest) { r.Limit = ^uint32(0) }},
		{"leading identifier space", func(r *identitytest.PasskeyListRequest) { r.After = " private-reference" }},
		{"trailing identifier space", func(r *identitytest.PasskeyListRequest) { r.After = "private-reference " }},
		{"identifier control", func(r *identitytest.PasskeyListRequest) { r.After = "private\x7f" }},
		{"identifier invalid UTF8", func(r *identitytest.PasskeyListRequest) { r.After = "private\xff" }},
		{"identifier beyond byte bound", func(r *identitytest.PasskeyListRequest) { r.After = strings.Repeat("é", 65) }},
		{"unadopted session", func(r *identitytest.PasskeyListRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.PasskeyListRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"foreign host", func(r *identitytest.PasskeyListRequest) { r.Origin = "https://private.invalid:443" }},
		{"HTTP origin", func(r *identitytest.PasskeyListRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.PasskeyListRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.PasskeyListRequest) { r.Origin += "?targetSubjectID=private" }},
		{"no client", func(r *identitytest.PasskeyListRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.PasskeyListRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"ambient proxy", func(r *identitytest.PasskeyListRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			request := passkeyListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			test.change(&request)
			response, err := identitytest.IdentitytestPasskeyList(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid passkey read reached the network or returned a response")
			}
			if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), request.Origin) {
				t.Fatal("passkey validation exposed private input or custody")
			}
		})
	}
}

func TestIdentitytestPasskeyListAnonymousNativeDenial(t *testing.T) {
	request := passkeyListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/passkey/list" || r.URL.RawQuery != "" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" {
			t.Error("anonymous passkey read changed the native request or borrowed authority")
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"denied"}`)
	}))
	request.Session = nil
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestPasskeyList(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("passkey read reclassified anonymous native denial")
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil || string(body) != `{"error":"denied"}` || response.StatusCode != http.StatusForbidden || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous passkey read changed denial custody or accessed ambient credentials")
	}
}

func TestIdentitytestPasskeyListLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestPasskeyList(owner, context.Background(), identitytest.PasskeyListRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("passkey read accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestPasskeyList(t, nil, identitytest.PasskeyListRequest{}); response != nil || err == nil {
		t.Fatal("passkey read accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestPasskeyList(t, ctx, identitytest.PasskeyListRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("passkey read lost original cancellation")
	}
	var expired identitytest.PasskeyListRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = passkeyListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("expired fixture reached network") }))
	})
	if response, err := identitytest.IdentitytestPasskeyList(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("passkey read accepted a cleaned-up fixture")
	}
	request := passkeyListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestPasskeyList(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("passkey read canceled caller-owned body before handoff")
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("passkey read failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("passkey request cleanup did not cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("passkey request cleanup did not close the response")
	}
	original, err := identitytest.IdentitytestCookies(t.Context(), identitytest.IdentitytestCookiesRequest{Session: *request.Session})
	endpoint, _ := url.Parse(request.Origin)
	if err != nil || len(original.Jar.Cookies(endpoint)) != 1 {
		t.Fatal("request cleanup invalidated its borrower's original cookie")
	}
}

func TestIdentitytestPasskeyListTransportFailureIsScoped(t *testing.T) {
	var calls atomic.Int32
	request := passkeyListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise failed passkey read")
			return
		}
		_ = connection.Close()
	}))
	response, err := identitytest.IdentitytestPasskeyList(t, t.Context(), request)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 || strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") {
		t.Fatal("passkey read repeated failed IO or exposed private transport details")
	}
}

func TestPasskeyListRequestRedactsCustody(t *testing.T) {
	request := identitytest.PasskeyListRequest{Origin: "private-origin", After: "private-reference", Session: new(identitytest.SessionFixture)}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if strings.Contains(printed, "private") || !strings.Contains(printed, "REDACTED") {
			t.Fatal("passkey request formatting disclosed session or selection")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("passkey request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("passkey request allowed implicit textual export")
	}
}

func passkeyListRequest(t *testing.T, handler http.Handler) identitytest.PasskeyListRequest {
	t.Helper()
	// This committed protocol fixture proves cookie transport, not Reference
	// authentication. The primary owns the real Reference WebAuthn consumer.
	base := inventoryRequest(t, handler)
	return identitytest.PasskeyListRequest{Client: base.Client, Origin: base.Origin, Session: base.Session}
}
