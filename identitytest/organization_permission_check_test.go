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

func TestIdentitytestOrganizationPermissionCheckPreservesExactSelectorAndDecision(t *testing.T) {
	for i, shape := range []struct {
		organizationID, action, resourceType, resourceID string
		epoch                                            uint64
		decision                                         string
	}{
		{"Original-organization", "document.read", "document", "one", 4, "allow"},
		{"Original/Org?Ü&=+%#", "Original/ActionÜ&=+%#", "Original/TypeÜ&=+%#", "Original/ResourceÜ&=+%#", 5, "deny"},
		{strings.Repeat("é", 64), strings.Repeat("é", 64), strings.Repeat("é", 64), strings.Repeat("é", 64), ^uint64(0), "deny"},
		// The committed native decoder excludes ASCII whitespace, not Unicode whitespace.
		{"\u00a0Organization\u00a0", "Action\u0085", "Type\u2003", "Resource\u00a0", 1, "allow"},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var calls atomic.Int32
			wantBody := `{"decision":"` + shape.decision + `","organizationVersion":` + strconv.FormatUint(shape.epoch, 10) + `}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertOrganizationPermissionCheck(t, r, shape.organizationID, shape.epoch, shape.action, shape.resourceType, shape.resourceID, apiKeyCreateBearer)
				_, _ = io.WriteString(w, wantBody)
			}))
			t.Cleanup(server.Close)
			request := organizationPermissionCheckRequest(t, server)
			request.OrganizationID, request.OrganizationVersion = shape.organizationID, shape.epoch
			request.Action, request.ResourceType, request.ResourceID = shape.action, shape.resourceType, shape.resourceID
			response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("original permission check failed", err)
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != wantBody || calls.Load() != 1 || request.OrganizationVersion != shape.epoch || request.Action != shape.action || response.Request.GetBody != nil {
				t.Fatal("helper changed exact permission selector, native decision or request ownership")
			}
		})
	}
}

func TestIdentitytestOrganizationPermissionCheckPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 421, 429, 503, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertOrganizationPermissionCheck(t, r, "Original-organization", 4, "document.read", "document", "one", apiKeyCreateBearer)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "7")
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
			request := organizationPermissionCheckRequest(t, server)
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("helper invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("helper consumed withheld native body before handoff", err)
			}
			defer response.Body.Close()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Retry-After") != "7" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 {
				t.Fatal("helper consumed, translated or rebuilt native response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("helper changed caller custody, followed redirect or automatically retried")
			}
		})
	}
}

func TestIdentitytestOrganizationPermissionCheckAnonymousNativeRejection(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertOrganizationPermissionCheck(t, r, "Original-organization", 4, "document.read", "document", "one", "")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
	}))
	t.Cleanup(server.Close)
	request := organizationPermissionCheckRequest(t, server)
	request.Bearer = ""
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("anonymous probe did not return native rejection", err)
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(response.Body)
	if readErr != nil || string(body) != `{"error":"invalid_request"}` || response.StatusCode != http.StatusBadRequest || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous probe acquired ambient authority or reclassified native rejection")
	}
}

func TestIdentitytestOrganizationPermissionCheckRejectsInvalidInputsBeforeConnect(t *testing.T) {
	for _, field := range []string{"organizationID", "action", "resourceType", "resourceID"} {
		for i, value := range []string{"", strings.Repeat("a", 129), strings.Repeat("é", 65), "private\xff", "private value", "private\tvalue", "private\x00value", "private\x7fvalue", "private*", "private?"} {
			if field == "organizationID" && (strings.Contains(value, "*") || strings.Contains(value, "?")) {
				continue // Native organization boundedID permits these literal characters.
			}
			t.Run(field+"/"+strconv.Itoa(i), func(t *testing.T) {
				assertPermissionCheckRejectedBeforeConnect(t, func(r *identitytest.OrganizationPermissionCheckRequest) {
					switch field {
					case "organizationID":
						r.OrganizationID = value
					case "action":
						r.Action = value
					case "resourceType":
						r.ResourceType = value
					case "resourceID":
						r.ResourceID = value
					}
				})
			})
		}
	}
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.OrganizationPermissionCheckRequest)
	}{
		{"zero epoch", func(r *identitytest.OrganizationPermissionCheckRequest) { r.OrganizationVersion = 0 }},
		{"prefixed bearer", func(r *identitytest.OrganizationPermissionCheckRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"malformed bearer", func(r *identitytest.OrganizationPermissionCheckRequest) { r.Bearer = "private\r\n" }},
		{"nil client", func(r *identitytest.OrganizationPermissionCheckRequest) { r.Client = nil }},
		{"HTTP origin", func(r *identitytest.OrganizationPermissionCheckRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"foreign host", func(r *identitytest.OrganizationPermissionCheckRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.OrganizationPermissionCheckRequest) { r.Origin += "/" }},
		{"authority override query", func(r *identitytest.OrganizationPermissionCheckRequest) { r.Origin += "?userID=other" }},
		{"unverified TLS", func(r *identitytest.OrganizationPermissionCheckRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.OrganizationPermissionCheckRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"HTTP2 protocols", func(r *identitytest.OrganizationPermissionCheckRequest) {
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = protocols
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) { assertPermissionCheckRejectedBeforeConnect(t, scenario.change) })
	}
}

func assertPermissionCheckRejectedBeforeConnect(t *testing.T, change func(*identitytest.OrganizationPermissionCheckRequest)) {
	t.Helper()
	var connections, calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	request := organizationPermissionCheckRequest(t, server)
	change(&request)
	response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, t.Context(), request)
	if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || connections.Load() != 0 || calls.Load() != 0 {
		t.Fatal("invalid permission selector reached authority or opened connection")
	}
}

func TestIdentitytestOrganizationPermissionCheckLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestOrganizationPermissionCheck(owner, context.Background(), identitytest.OrganizationPermissionCheckRequest{}); response != nil || err == nil {
			t.Fatal("helper accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, nil, identitytest.OrganizationPermissionCheckRequest{}); response != nil || err == nil {
		t.Fatal("helper accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, ctx, identitytest.OrganizationPermissionCheckRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("helper lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := organizationPermissionCheckRequest(t, server)
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOrganizationPermissionCheck(t, context.Background(), request)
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

func TestIdentitytestOrganizationPermissionCheckInFlightCancellationAndNoAutomaticRetry(t *testing.T) {
	for _, mode := range []string{"context", "client timeout", "transport failure"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "transport failure" {
					connection, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot exercise failed native permission check")
						return
					}
					_ = connection.Close()
					return
				}
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			request := organizationPermissionCheckRequest(t, server)
			ctx := t.Context()
			if mode == "context" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			} else if mode == "client timeout" {
				request.Client.Timeout = 200 * time.Millisecond
			}
			response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, ctx, request)
			if response != nil || err == nil || calls.Load() != 1 {
				t.Fatal("helper lost cancellation, fabricated response or automatically retried")
			}
			if mode == "context" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("helper lost original context deadline")
			}
			for _, private := range []string{request.Origin, request.Bearer, request.OrganizationID, request.Action, request.ResourceType, request.ResourceID} {
				if strings.Contains(err.Error(), private) {
					t.Fatal("helper error exposed bearer, permission selector or private transport details")
				}
			}
		})
	}
}

func TestIdentitytestOrganizationPermissionCheckRequestRedactsCustody(t *testing.T) {
	request := identitytest.OrganizationPermissionCheckRequest{Origin: "private-origin", Bearer: "private-bearer", OrganizationID: "private-organization", OrganizationVersion: 4, Action: "private-action", ResourceType: "private-type", ResourceID: "private-resource"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.OrganizationPermissionCheckRequest([REDACTED])" {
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

func organizationPermissionCheckRequest(t *testing.T, server *httptest.Server) identitytest.OrganizationPermissionCheckRequest {
	t.Helper()
	// This real TLS fixture observes transport, not native authorization. The
	// Reference journey supplies the original member and actual role changes.
	client := passwordLoginRequest(t, server).Client
	t.Cleanup(client.CloseIdleConnections)
	return identitytest.OrganizationPermissionCheckRequest{Client: client, Origin: server.URL, Bearer: apiKeyCreateBearer, OrganizationID: "Original-organization", OrganizationVersion: 4, Action: "document.read", ResourceType: "document", ResourceID: "one"}
}

func assertOrganizationPermissionCheck(t *testing.T, r *http.Request, organizationID string, epoch uint64, action, resourceType, resourceID, bearer string) {
	t.Helper()
	query := url.Values{"organizationID": {organizationID}, "organizationVersion": {strconv.FormatUint(epoch, 10)}, "action": {action}, "resourceType": {resourceType}, "resourceID": {resourceID}}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/organization/permission-check" || r.URL.EscapedPath() != "/v1/organization/permission-check" || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery || len(r.Trailer) != 0 || r.ProtoMajor != 1 {
		t.Error("helper changed exact five-field permission query or bodyless HTTP/1 read")
	}
	for _, header := range []string{"Origin", "Content-Type", "X-CSRF-Token", "Idempotency-Key", "X-API-Key"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("helper introduced authority or metadata outside the native read contract")
		}
	}
	if len(r.Cookies()) != 0 || bearer == "" && len(r.Header.Values("Authorization")) != 0 || bearer != "" && (r.Header.Get("Authorization") != "Bearer "+bearer || len(r.Header.Values("Authorization")) != 1) {
		t.Error("helper changed original bearer custody or introduced ambient authority")
	}
}
