package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

const (
	scimRevokeConnection = "AAAAAAAAAAAAAAAAAAAAAQ"
	scimRevokeToken      = "AAAAAAAAAAAAAAAAAAAABQ"
	scimRevokeCSRF       = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func TestIdentitytestSCIMManagedTokenRevokeCookiePreservesOriginalSelectionAndExplicitRepeat(t *testing.T) {
	for _, profile := range []struct {
		origin  string
		version uint64
	}{
		{"", 7}, {"https://identity.example.invalid", ^uint64(0) - 1},
	} {
		t.Run(strconv.FormatUint(profile.version, 10), func(t *testing.T) {
			var calls atomic.Int32
			request := scimManagedTokenRevokeCookieRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				wire, err := io.ReadAll(r.Body)
				want := `{"connectionID":"` + scimRevokeConnection + `","expectedVersion":` + strconv.FormatUint(profile.version, 10) + `,"tokenID":"` + scimRevokeToken + `"}`
				if err != nil || string(wire) != want || r.Method != http.MethodPost || r.URL.Path != "/v1/scim/connection-token-revoke" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ProtoMajor != 1 {
					t.Error("token withdrawal changed exact native route or named token intent")
				}
				origin := "https://" + r.Host
				if profile.origin != "" && origin != profile.origin {
					t.Error("token withdrawal changed configured HTTP authority")
				}
				cookie, cookieErr := r.Cookie("__Host-identity")
				if cookieErr != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != scimRevokeCSRF || len(r.Header.Values("X-CSRF-Token")) != 1 || r.Header.Get("Authorization") != "" || len(r.Header.Values("Idempotency-Key")) != 0 {
					t.Error("token withdrawal replaced original administrator cookie/proof or added alternate authority")
				}
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true})
				w.Header().Set("X-CSRF-Token", "synthetic-replacement-proof")
				io.WriteString(w, `{"propagation":"revoked"}`)
			}))
			request.ExpectedVersion = profile.version
			if profile.origin != "" {
				request.ReferenceOrigin = profile.origin
			}
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			for range 2 {
				response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, t.Context(), request)
				if err != nil || response == nil {
					t.Fatal("original named token withdrawal failed", err)
				}
				wire, readErr := io.ReadAll(response.Body)
				response.Body.Close()
				if readErr != nil || string(wire) != `{"propagation":"revoked"}` || response.Request.GetBody != nil || response.Header.Get("X-CSRF-Token") != "synthetic-replacement-proof" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != request.Origin+"/v1/scim/connection-token-revoke" {
					t.Fatal("token withdrawal altered native result or physical TLS request custody")
				}
			}
			if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Transport != originalTransport || request.Client.Jar != ambient || request.Client.Timeout != 0 {
				t.Fatal("token withdrawal replayed automatically or changed caller browser custody")
			}
		})
	}
}

func TestIdentitytestSCIMManagedTokenRevokeCookieReturnsUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 409, 429, 503, 302, 307} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			request := scimManagedTokenRevokeCookieRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://foreign.invalid/never")
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					io.WriteString(w, `{"native":"unparsed token withdrawal result"}`)
				case <-r.Context().Done():
				}
			}))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("token withdrawal invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("token withdrawal consumed withheld result before handoff", err)
			}
			defer response.Body.Close()
			wire, readErr := io.ReadAll(response.Body)
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if readErr != nil || string(wire) != `{"native":"unparsed token withdrawal result"}` || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("Location") != "https://foreign.invalid/never" || calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) {
				t.Fatal("token withdrawal interpreted native result, followed redirect or renewed caller deadline")
			}
		})
	}
}

func TestIdentitytestSCIMManagedTokenRevokeCookieRejectsInvalidInputsBeforeIO(t *testing.T) {
	for _, change := range []func(*identitytest.SCIMManagedTokenRevokeCookieRequest){
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.ConnectionID = "" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAR" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.TokenID = "" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.TokenID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.TokenID = scimRevokeToken + "=" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.ExpectedVersion = 0 },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.ExpectedVersion = ^uint64(0) },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.CSRF = "" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.CSRF = "invalid-proof" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.Session = identitytest.SessionFixture{} },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) {
			other := scimManagedTokenRevokeCookieRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("foreign fixture used") }))
			r.Session = other.Session
		},
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.Client = nil },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.Origin += "?connectionID=other" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) { r.ReferenceOrigin = "" },
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) {
			r.ReferenceOrigin = "http://identity.example.invalid"
		},
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) {
			r.ReferenceOrigin = "https://identity.example.invalid/path"
		},
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		},
		func(r *identitytest.SCIMManagedTokenRevokeCookieRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		},
	} {
		var calls atomic.Int32
		request := scimManagedTokenRevokeCookieRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		change(&request)
		if response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, t.Context(), request); response != nil || err == nil || calls.Load() != 0 {
			t.Fatal("invalid named token withdrawal reached HTTP")
		}
	}
}

func TestIdentitytestSCIMManagedTokenRevokeCookieLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(owner, context.Background(), identitytest.SCIMManagedTokenRevokeCookieRequest{}); response != nil || err == nil {
			t.Fatal("token withdrawal accepted absent owner")
		}
	}
	if response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, nil, identitytest.SCIMManagedTokenRevokeCookieRequest{}); response != nil || err == nil {
		t.Fatal("token withdrawal accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, ctx, identitytest.SCIMManagedTokenRevokeCookieRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("token withdrawal lost original cancellation")
	}
	var expired identitytest.SCIMManagedTokenRevokeCookieRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = scimManagedTokenRevokeCookieRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("closed fixture reached HTTP") }))
	})
	if response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("token withdrawal accepted closed fixture")
	}
	request := scimManagedTokenRevokeCookieRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("token withdrawal cancelled original body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("token withdrawal did not bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("token withdrawal cleanup failed to cancel response")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("token withdrawal cleanup failed to close response")
	}
	request.Client.Timeout = 50 * time.Millisecond
	response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("token withdrawal did not return native headers", err)
	}
	defer response.Body.Close()
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("token withdrawal exceeded earlier client timeout")
	}
}

func TestSCIMManagedTokenRevokeCookieRequestRedactsCustody(t *testing.T) {
	request := identitytest.SCIMManagedTokenRevokeCookieRequest{Origin: "https://private.invalid", ReferenceOrigin: "https://private-authority.invalid", CSRF: "private-proof", ConnectionID: "private-connection", TokenID: "private-token"}
	for _, wire := range []string{fmt.Sprint(request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(wire, "private") {
			t.Fatal("token withdrawal formatting disclosed borrowed custody")
		}
	}
	if wire, err := json.Marshal(request); err == nil || len(wire) != 0 {
		t.Fatal("token withdrawal implicitly serialized JSON custody")
	}
	if wire, err := request.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("token withdrawal implicitly serialized text custody")
	}
}

func scimManagedTokenRevokeCookieRequest(t *testing.T, handler http.Handler) identitytest.SCIMManagedTokenRevokeCookieRequest {
	t.Helper()
	// This real TLS fixture proves transport custody, not native administrator
	// authorization, bearer withdrawal or durable same-command recovery.
	base := inventoryRequest(t, handler)
	return identitytest.SCIMManagedTokenRevokeCookieRequest{Client: base.Client, Origin: base.Origin, ReferenceOrigin: base.Origin, Session: *base.Session, CSRF: scimRevokeCSRF, ConnectionID: scimRevokeConnection, TokenID: scimRevokeToken, ExpectedVersion: 7}
}
