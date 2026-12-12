package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationGetPreservesExactNativeIDAndBearer(t *testing.T) {
	for i, id := range []string{
		"a", "Original/Org?Ü&=+%#", "original&tenantID=other&userID=other", strings.Repeat("a", 128), strings.Repeat("é", 64),
		// Native boundedID excludes ASCII whitespace/control and DEL only.
		// These Unicode values must not be trimmed or rejected by the consumer.
		"\u00a0Original\u00a0", "Original\u0085ID", "Original\u2003ID",
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertOrganizationGet(t, r, id, apiKeyCreateBearer)
				_, _ = io.WriteString(w, `{"organization":{"id":"native-id","name":"Native name","slug":"native","version":7},"membership":{"userID":"native-user","role":"member","version":3}}`)
			}))
			t.Cleanup(server.Close)
			request := organizationGetRequest(t, server)
			request.OrganizationID = id
			response, err := identitytest.IdentitytestOrganizationGet(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("helper rejected or changed a native-valid organization selector", err)
			}
			defer response.Body.Close()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != `{"organization":{"id":"native-id","name":"Native name","slug":"native","version":7},"membership":{"userID":"native-user","role":"member","version":3}}` || calls.Load() != 1 || request.OrganizationID != id || response.Request.GetBody != nil {
				t.Fatal("helper interpreted native result, replaced input or performed extra IO")
			}
		})
	}
}

func TestIdentitytestOrganizationGetPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 421, 429, 503, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertOrganizationGet(t, r, "Original-organization", apiKeyCreateBearer)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-not-adopted", Secure: true})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			request := organizationGetRequest(t, server)
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("helper invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestOrganizationGet(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("helper read withheld native body before handoff", err)
			}
			defer response.Body.Close()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Retry-After") != "7" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 {
				t.Fatal("helper consumed, translated or rebuilt native response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("helper changed caller custody, followed a redirect or automatically retried")
			}
		})
	}
}

func TestIdentitytestOrganizationGetAnonymousNativeRejection(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertOrganizationGet(t, r, "Original-organization", "")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
	}))
	t.Cleanup(server.Close)
	request := organizationGetRequest(t, server)
	request.Bearer = ""
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestOrganizationGet(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("anonymous probe did not return native rejection", err)
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(response.Body)
	if readErr != nil || string(body) != `{"error":"invalid_request"}` || response.StatusCode != http.StatusBadRequest || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous probe acquired ambient authority or reclassified native rejection")
	}
}

func TestIdentitytestOrganizationGetRejectsInvalidInputsBeforeConnect(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.OrganizationGetRequest)
	}{
		{"missing ID", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = "" }},
		{"long ID", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = strings.Repeat("a", 129) }},
		{"long UTF8 ID", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = strings.Repeat("é", 65) }},
		{"invalid UTF8 ID", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = "private\xff" }},
		{"ASCII space", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = " Original" }},
		{"ASCII tab", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = "Original\tID" }},
		{"ASCII newline", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = "Original\nID" }},
		{"ASCII NUL", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = "Original\x00ID" }},
		{"ASCII DEL", func(r *identitytest.OrganizationGetRequest) { r.OrganizationID = "Original\x7fID" }},
		{"prefixed bearer", func(r *identitytest.OrganizationGetRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"malformed bearer", func(r *identitytest.OrganizationGetRequest) { r.Bearer = "private\r\n" }},
		{"nil client", func(r *identitytest.OrganizationGetRequest) { r.Client = nil }},
		{"HTTP origin", func(r *identitytest.OrganizationGetRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"foreign host", func(r *identitytest.OrganizationGetRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.OrganizationGetRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.OrganizationGetRequest) { r.Origin += "?userID=other" }},
		{"unverified TLS", func(r *identitytest.OrganizationGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.OrganizationGetRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var connections, calls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			request := organizationGetRequest(t, server)
			scenario.change(&request)
			response, err := identitytest.IdentitytestOrganizationGet(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || connections.Load() != 0 || calls.Load() != 0 {
				t.Fatal("invalid organization input reached authority or opened a connection")
			}
		})
	}
}

func TestIdentitytestOrganizationGetLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestOrganizationGet(owner, context.Background(), identitytest.OrganizationGetRequest{}); response != nil || err == nil {
			t.Fatal("helper accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestOrganizationGet(t, nil, identitytest.OrganizationGetRequest{}); response != nil || err == nil {
		t.Fatal("helper accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOrganizationGet(t, ctx, identitytest.OrganizationGetRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("helper lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := organizationGetRequest(t, server)
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOrganizationGet(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("helper canceled caller-owned body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("helper failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("cleanup failed to cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("cleanup failed to close response body")
	}
}

func TestIdentitytestOrganizationGetInFlightCancellationAndNoAutomaticRetry(t *testing.T) {
	for _, mode := range []string{"context", "client timeout", "transport failure"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "transport failure" {
					connection, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot exercise failed native read")
						return
					}
					_ = connection.Close()
					return
				}
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			request := organizationGetRequest(t, server)
			ctx := t.Context()
			if mode == "context" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			} else if mode == "client timeout" {
				request.Client.Timeout = 200 * time.Millisecond
			}
			response, err := identitytest.IdentitytestOrganizationGet(t, ctx, request)
			if response != nil || err == nil || calls.Load() != 1 {
				t.Fatal("helper lost cancellation, fabricated a response or automatically retried")
			}
			if mode == "context" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("helper lost original context deadline")
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), request.Bearer) || strings.Contains(err.Error(), request.OrganizationID) {
				t.Fatal("helper error exposed bearer, selector or private transport details")
			}
		})
	}
}

func TestIdentitytestOrganizationGetRequestRedactsCustody(t *testing.T) {
	request := identitytest.OrganizationGetRequest{Origin: "private-origin", Bearer: "private-bearer", OrganizationID: "private-organization"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.OrganizationGetRequest([REDACTED])" {
			t.Fatal("request formatting traversed borrowed custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("request allowed implicit textual export")
	}
}

func organizationGetRequest(t *testing.T, server *httptest.Server) identitytest.OrganizationGetRequest {
	t.Helper()
	// This real TLS protocol fixture proves transport behavior, not Reference
	// authentication. The primary-owned Reference proof supplies native authority.
	client := passwordLoginRequest(t, server).Client
	t.Cleanup(client.CloseIdleConnections)
	return identitytest.OrganizationGetRequest{Client: client, Origin: server.URL, Bearer: apiKeyCreateBearer, OrganizationID: "Original-organization"}
}

func assertOrganizationGet(t *testing.T, r *http.Request, organizationID, bearer string) {
	t.Helper()
	query := url.Values{"organizationID": {organizationID}}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/organization/get" || r.URL.EscapedPath() != "/v1/organization/get" || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery || len(r.Trailer) != 0 || r.ProtoMajor != 1 {
		t.Error("helper changed exact organization selector, route or bodyless HTTP/1 read")
	}
	if len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 || len(r.Header.Values("X-API-Key")) != 0 {
		t.Error("helper introduced ambient cookie authority or mutation metadata")
	}
	if bearer == "" {
		if len(r.Header.Values("Authorization")) != 0 {
			t.Error("anonymous probe acquired bearer authority")
		}
	} else if r.Header.Get("Authorization") != "Bearer "+bearer || len(r.Header.Values("Authorization")) != 1 {
		t.Error("helper changed original bearer custody")
	}
}
