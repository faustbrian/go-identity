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

func TestIdentitytestOrganizationAdminTeamListPreservesQueryAndExplicitContinuation(t *testing.T) {
	for i, shape := range []struct {
		organizationID string
		limit          uint16
		cursor         string
	}{
		{"Original-organization", 1, ""},
		{"Original/Org?Ü&=+%#", 2, "Original/Team?Ü&=+%#"},
		{strings.Repeat("é", 64), 100, strings.Repeat("é", 64)},
		{"\u00a0Original\u00a0", 2, "Original\u0085\u2003Team"},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			const next = "Native/Next?Ü&=+%#"
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				cursor := shape.cursor
				if call == 2 {
					cursor = next
				}
				assertOrganizationAdminTeamList(t, r, shape.organizationID, shape.limit, cursor, apiKeyCreateBearer)
				if call == 1 {
					_, _ = io.WriteString(w, `{"organizationVersion":7,"teams":[{"id":"native-team","name":"Native team","version":3}],"nextCursor":"`+next+`"}`)
				} else {
					_, _ = io.WriteString(w, `{"organizationVersion":8,"teams":[]}`)
				}
			}))
			t.Cleanup(server.Close)
			request := organizationAdminTeamListRequest(t, server)
			request.OrganizationID, request.Limit, request.Cursor = shape.organizationID, shape.limit, shape.cursor
			response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("original manager team page failed", err)
			}
			var page struct {
				OrganizationVersion uint64 `json:"organizationVersion"`
				NextCursor          string `json:"nextCursor"`
				Teams               []struct {
					ID      string `json:"id"`
					Name    string `json:"name"`
					Version uint64 `json:"version"`
				} `json:"teams"`
			}
			err = json.NewDecoder(response.Body).Decode(&page)
			_ = response.Body.Close()
			if err != nil || page.OrganizationVersion != 7 || len(page.Teams) != 1 || page.Teams[0].ID != "native-team" || page.Teams[0].Version != 3 || page.NextCursor != next || calls.Load() != 1 || request.Cursor != shape.cursor {
				t.Fatal("helper changed native page or automatically followed its continuation")
			}
			request.Cursor = page.NextCursor
			response, err = identitytest.IdentitytestOrganizationAdminTeamList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("explicit native team continuation failed", err)
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"organizationVersion":8,"teams":[]}` || calls.Load() != 2 || response.Request.GetBody != nil {
				t.Fatal("helper changed empty native page or performed extra IO")
			}
		})
	}
}

func TestIdentitytestOrganizationAdminTeamListPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 421, 429, 503, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertOrganizationAdminTeamList(t, r, "Original-organization", 1, "", apiKeyCreateBearer)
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
			request := organizationAdminTeamListRequest(t, server)
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("helper invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("helper read withheld native body before handoff", err)
			}
			defer response.Body.Close()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Retry-After") != "7" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 {
				t.Fatal("helper consumed, translated or rebuilt native response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("helper changed caller custody, followed redirect or retried")
			}
		})
	}
}

func TestIdentitytestOrganizationAdminTeamListAnonymousNativeRejection(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertOrganizationAdminTeamList(t, r, "Original-organization", 1, "", "")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
	}))
	t.Cleanup(server.Close)
	request := organizationAdminTeamListRequest(t, server)
	request.Bearer = ""
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("anonymous probe did not return native rejection", err)
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(response.Body)
	if readErr != nil || string(body) != `{"error":"invalid_request"}` || response.StatusCode != http.StatusBadRequest || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous probe acquired ambient authority or reclassified denial")
	}
}

func TestIdentitytestOrganizationAdminTeamListRejectsInvalidInputsBeforeConnect(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.OrganizationAdminTeamListRequest)
	}{
		{"missing organization", func(r *identitytest.OrganizationAdminTeamListRequest) { r.OrganizationID = "" }},
		{"long organization", func(r *identitytest.OrganizationAdminTeamListRequest) {
			r.OrganizationID = strings.Repeat("a", 129)
		}},
		{"invalid UTF8 organization", func(r *identitytest.OrganizationAdminTeamListRequest) { r.OrganizationID = "private\xff" }},
		{"organization ASCII whitespace", func(r *identitytest.OrganizationAdminTeamListRequest) { r.OrganizationID = "Original organization" }},
		{"missing required limit", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Limit = 0 }},
		{"limit above native bound", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Limit = 101 }},
		{"long cursor", func(r *identitytest.OrganizationAdminTeamListRequest) {
			r.Cursor = strings.Repeat("a", 129)
		}},
		{"long UTF8 cursor", func(r *identitytest.OrganizationAdminTeamListRequest) {
			r.Cursor = strings.Repeat("é", 65)
		}},
		{"invalid UTF8 cursor", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Cursor = "private\xff" }},
		{"cursor ASCII whitespace", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Cursor = "Original team" }},
		{"cursor control", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Cursor = "Original\x00team" }},
		{"cursor DEL", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Cursor = "Original\x7fteam" }},
		{"prefixed bearer", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"malformed bearer", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Bearer = "private\r\n" }},
		{"nil client", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Client = nil }},
		{"HTTP origin", func(r *identitytest.OrganizationAdminTeamListRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"foreign host", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Origin += "/" }},
		{"subject override", func(r *identitytest.OrganizationAdminTeamListRequest) { r.Origin += "?userID=other" }},
		{"unverified TLS", func(r *identitytest.OrganizationAdminTeamListRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.OrganizationAdminTeamListRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var connections atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("invalid request reached handler") }))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			request := organizationAdminTeamListRequest(t, server)
			scenario.change(&request)
			response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || connections.Load() != 0 {
				t.Fatal("invalid manager team input opened a connection")
			}
		})
	}
}

func TestIdentitytestOrganizationAdminTeamListLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestOrganizationAdminTeamList(owner, context.Background(), identitytest.OrganizationAdminTeamListRequest{}); response != nil || err == nil {
			t.Fatal("helper accepted absent owner")
		}
	}
	if response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, nil, identitytest.OrganizationAdminTeamListRequest{}); response != nil || err == nil {
		t.Fatal("helper accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, ctx, identitytest.OrganizationAdminTeamListRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("helper lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := organizationAdminTeamListRequest(t, server)
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOrganizationAdminTeamList(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("helper canceled unread body before handoff", err)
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

func TestIdentitytestOrganizationAdminTeamListInFlightCancellationAndNoRetry(t *testing.T) {
	for _, mode := range []string{"context", "client timeout", "transport failure"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "transport failure" {
					connection, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot exercise failed read")
						return
					}
					_ = connection.Close()
					return
				}
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			request := organizationAdminTeamListRequest(t, server)
			request.Cursor = "Original-private-team"
			ctx := t.Context()
			if mode == "context" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			} else if mode == "client timeout" {
				request.Client.Timeout = 200 * time.Millisecond
			}
			response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, ctx, request)
			if response != nil || err == nil || calls.Load() != 1 {
				t.Fatal("helper fabricated response, lost cancellation or retried")
			}
			if mode == "context" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("helper lost original deadline")
			}
			for _, secret := range []string{request.Origin, request.Bearer, request.OrganizationID, request.Cursor} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("helper error exposed borrowed custody")
				}
			}
		})
	}
}

func TestIdentitytestOrganizationAdminTeamListRequestRedactsCustody(t *testing.T) {
	request := identitytest.OrganizationAdminTeamListRequest{Origin: "private-origin", Bearer: "private-bearer", OrganizationID: "private-organization", Cursor: "private-team", Limit: 7}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.OrganizationAdminTeamListRequest([REDACTED])" {
			t.Fatal("formatting traversed borrowed custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("request allowed implicit text export")
	}
}

func organizationAdminTeamListRequest(t *testing.T, server *httptest.Server) identitytest.OrganizationAdminTeamListRequest {
	t.Helper()
	// This real TLS fixture proves transport behavior, not native authority.
	client := passwordLoginRequest(t, server).Client
	t.Cleanup(client.CloseIdleConnections)
	return identitytest.OrganizationAdminTeamListRequest{Client: client, Origin: server.URL, Bearer: apiKeyCreateBearer, OrganizationID: "Original-organization", Limit: 1}
}

func assertOrganizationAdminTeamList(t *testing.T, r *http.Request, org string, limit uint16, cursor, bearer string) {
	t.Helper()
	query := url.Values{"organizationID": {org}, "limit": {strconv.FormatUint(uint64(limit), 10)}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/organization/team/list" || r.URL.EscapedPath() != "/v1/organization/team/list" || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery || len(r.Trailer) != 0 || r.ProtoMajor != 1 {
		t.Error("helper changed exact manager query, route or bodyless HTTP/1 read")
	}
	for _, header := range []string{"Origin", "Content-Type", "X-CSRF-Token", "Idempotency-Key", "X-API-Key"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("helper introduced authority or mutation metadata")
		}
	}
	if len(r.Cookies()) != 0 || bearer == "" && len(r.Header.Values("Authorization")) != 0 || bearer != "" && (r.Header.Get("Authorization") != "Bearer "+bearer || len(r.Header.Values("Authorization")) != 1) {
		t.Error("helper substituted original bearer or ambient authority")
	}
}
