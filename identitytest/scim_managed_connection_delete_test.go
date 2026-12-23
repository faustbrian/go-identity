package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const (
	scimDeleteConnection = "AAAAAAAAAAAAAAAAAAAAAQ"
	scimDeleteCSRF       = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func TestIdentitytestSCIMManagedConnectionDeletePreservesOriginalSelectionAndExplicitRepeat(t *testing.T) {
	for _, profile := range []struct {
		origin  string
		version uint64
	}{
		{"", 7}, {"https://identity.example.invalid", ^uint64(0) - 1},
	} {
		t.Run(strconv.FormatUint(profile.version, 10), func(t *testing.T) {
			var calls atomic.Int32
			request := scimManagedConnectionDeleteRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				wire, err := io.ReadAll(r.Body)
				want := `{"connectionID":"` + scimDeleteConnection + `","expectedVersion":` + strconv.FormatUint(profile.version, 10) + `}`
				if err != nil || string(wire) != want || r.Method != http.MethodPost || r.URL.Path != "/v1/scim/connection-delete" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ProtoMajor != 1 {
					t.Error("connection deletion changed exact native route or original selection")
				}
				origin := "https://" + r.Host
				if profile.origin != "" && origin != profile.origin {
					t.Error("connection deletion changed configured HTTP authority")
				}
				cookie, cookieErr := r.Cookie("__Host-identity")
				if cookieErr != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != scimDeleteCSRF || len(r.Header.Values("X-CSRF-Token")) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || len(r.Header.Values("Idempotency-Key")) != 0 {
					t.Error("connection deletion replaced original browser custody or added alternate authority")
				}
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true})
				w.Header().Set("X-CSRF-Token", "synthetic-replacement-proof")
				_, _ = io.WriteString(w, `{"native":"unparsed deletion state"}`)
			}))
			request.ExpectedVersion = profile.version
			if profile.origin != "" {
				request.ReferenceOrigin = profile.origin
			}
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			for range 2 {
				response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, t.Context(), request)
				if err != nil || response == nil {
					t.Fatal("original connection deletion request failed", err)
				}
				wire, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(wire) != `{"native":"unparsed deletion state"}` || response.Request.GetBody != nil || response.Header.Get("X-CSRF-Token") != "synthetic-replacement-proof" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != request.Origin+"/v1/scim/connection-delete" {
					t.Fatal("connection deletion altered native result or physical TLS custody")
				}
			}
			if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Transport != originalTransport || request.Client.Jar != ambient || request.Client.Timeout != 0 {
				t.Fatal("connection deletion repeated automatically or changed caller browser custody")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionDeleteReturnsUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 409, 429, 503, 302, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			request := scimManagedConnectionDeleteRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://foreign.invalid/never")
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, `{"native":"unparsed deletion state"}`)
				case <-r.Context().Done():
				}
			}))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("connection deletion invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("connection deletion consumed withheld body before handoff", err)
			}
			defer response.Body.Close()
			wire, readErr := io.ReadAll(response.Body)
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if readErr != nil || string(wire) != `{"native":"unparsed deletion state"}` || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("Location") != "https://foreign.invalid/never" || calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) {
				t.Fatal("connection deletion interpreted native result, followed redirect or renewed deadline")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionDeleteRejectsInvalidInputsBeforeIO(t *testing.T) {
	for _, change := range []func(*identitytest.SCIMManagedConnectionDeleteRequest){
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.Client = nil },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.Client.Transport = nil },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.ConnectionID = "" },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAR" },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.ExpectedVersion = 0 },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.ExpectedVersion = ^uint64(0) },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.CSRF = "" },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.CSRF = "synthetic-invalid" },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.Session = identitytest.SessionFixture{} },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) { r.Origin += "/" },
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) {
			r.ReferenceOrigin = "https://identity.example.invalid/path"
		},
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		},
		func(r *identitytest.SCIMManagedConnectionDeleteRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		},
	} {
		var calls atomic.Int32
		request := scimManagedConnectionDeleteRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		change(&request)
		response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, t.Context(), request)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
			t.Fatal("invalid connection deletion input was not rejected before HTTP")
		}
	}
}

func TestIdentitytestSCIMManagedConnectionDeleteLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(owner, context.Background(), identitytest.SCIMManagedConnectionDeleteRequest{}); response != nil || err == nil {
			t.Fatal("connection deletion accepted absent owner")
		}
	}
	if response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, nil, identitytest.SCIMManagedConnectionDeleteRequest{}); response != nil || err == nil {
		t.Fatal("connection deletion accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, ctx, identitytest.SCIMManagedConnectionDeleteRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("connection deletion lost original cancellation")
	}
	var expired identitytest.SCIMManagedConnectionDeleteRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = scimManagedConnectionDeleteRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("closed fixture reached HTTP") }))
	})
	if response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("connection deletion accepted closed fixture")
	}
	// The handler holds every body until cleanup, even after its request ends,
	// so no read can meet a clean end of body; only a client timeout ends one.
	release := make(chan struct{})
	request := scimManagedConnectionDeleteRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-release
	}))
	t.Cleanup(func() { close(release) })
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSCIMManagedConnectionDelete(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("connection deletion cancelled body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("connection deletion did not bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("connection deletion cleanup failed to cancel response")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection deletion cleanup failed to close response")
	}
	// Long enough for the headers under -race and load; the held body leaves
	// only the client timeout to end the read, well before the 8s response bound.
	request.Client.Timeout = 1500 * time.Millisecond
	started := time.Now()
	response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("connection deletion did not return native headers", err)
	}
	defer response.Body.Close()
	_, err = io.ReadAll(response.Body)
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || time.Since(started) >= 4*time.Second {
		t.Fatal("connection deletion exceeded earlier client timeout", err, time.Since(started))
	}
}

func TestIdentitytestSCIMManagedConnectionDeleteSanitizesUncertainIOWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	request := scimManagedConnectionDeleteRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain local IO")
			return
		}
		_ = connection.Close()
	}))
	response, err := identitytest.IdentitytestSCIMManagedConnectionDelete(t, t.Context(), request)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), request.Origin) || calls.Load() != 1 {
		t.Fatal("connection deletion accepted, replayed or disclosed uncertain IO")
	}
}

func TestSCIMManagedConnectionDeleteRequestRedactsCustody(t *testing.T) {
	request := identitytest.SCIMManagedConnectionDeleteRequest{Origin: "https://private.invalid", ReferenceOrigin: "https://private-authority.invalid", CSRF: "private-proof", ConnectionID: "private-connection"}
	for _, wire := range []string{fmt.Sprint(request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(wire, "private") {
			t.Fatal("connection deletion formatting disclosed borrowed custody")
		}
	}
	if wire, err := json.Marshal(request); err == nil || len(wire) != 0 {
		t.Fatal("connection deletion implicitly serialized JSON custody")
	}
	if wire, err := request.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("connection deletion implicitly serialized text custody")
	}
}

func scimManagedConnectionDeleteRequest(t *testing.T, handler http.Handler) identitytest.SCIMManagedConnectionDeleteRequest {
	t.Helper()
	// This real TLS fixture proves wire/response custody, not native deletion,
	// retained cleanup, administrator authority or durable original-result recovery.
	base := inventoryRequest(t, handler)
	return identitytest.SCIMManagedConnectionDeleteRequest{Client: base.Client, Origin: base.Origin, ReferenceOrigin: base.Origin, Session: *base.Session, CSRF: scimDeleteCSRF, ConnectionID: scimDeleteConnection, ExpectedVersion: 7}
}
