package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationMFAMyTeamsPreservesScopeAndExplicitContinuation(t *testing.T) {
	for i, scope := range []struct {
		organization string
		limit        uint16
		cursor       string
	}{
		{"Original-organization", 1, ""},
		{"Original/Org?Ü&=+%#", 2, "Original/Team?Ü&=+%#"},
		{strings.Repeat("é", 64), 100, strings.Repeat("é", 64)},
		{"\u00a0Original\u00a0", 2, "Original\u0085\u2003Team"},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			const next = "Native/Next?Ü&=+%#"
			const page = `{"organizationVersion":7,"teams":[{"id":"native-team","name":"Original name","version":3}],"nextCursor":"` + next + `"}`
			var calls atomic.Int32
			request := organizationMFAMyTeamsRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				cursor := scope.cursor
				if call == 2 {
					cursor = next
				}
				assertOrganizationMFAMyTeamsWire(t, r, scope.organization, scope.limit, cursor, true)
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				if call == 1 {
					io.WriteString(w, page)
				} else {
					io.WriteString(w, `{"organizationVersion":8,"teams":[]}`)
				}
			}))
			request.OrganizationID, request.Limit, request.Cursor = scope.organization, scope.limit, scope.cursor
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("original completed-MFA Teams page failed", err)
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil || string(body) != page || calls.Load() != 1 || request.OrganizationID != scope.organization || request.Cursor != scope.cursor || request.Limit != scope.limit {
				t.Fatal("Teams helper changed native scope/page or automatically followed its cursor")
			}
			request.Cursor = next
			response, err = identitytest.IdentitytestOrganizationMFAMyTeams(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("explicit native team-ID continuation failed", err)
			}
			body, readErr = io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil || string(body) != `{"organizationVersion":8,"teams":[]}` || calls.Load() != 2 || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("Teams helper changed empty page, original cookie or caller custody")
			}
		})
	}
}

func TestIdentitytestOrganizationMFAMyTeamsPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 421, 429, 503, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			request := organizationMFAMyTeamsRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertOrganizationMFAMyTeamsWire(t, r, "Original-organization", 1, "", true)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Native-Outcome", "retained")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("Teams helper invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("Teams helper consumed withheld native body before handoff", err)
			}
			defer response.Body.Close()
			wire, readErr := io.ReadAll(response.Body)
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if readErr != nil || string(wire) != body || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Retry-After") != "7" || response.Header.Get("Location") != "https://foreign.invalid/private" || !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 {
				t.Fatal("Teams helper translated native refusal/page, renewed deadline or followed redirect")
			}
		})
	}
}

func TestIdentitytestOrganizationMFAMyTeamsAnonymousNativeDenial(t *testing.T) {
	var calls atomic.Int32
	request := organizationMFAMyTeamsRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertOrganizationMFAMyTeamsWire(t, r, "Original-organization", 1, "", false)
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"denied"}`)
	}))
	request.Session = nil
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("anonymous Teams probe reclassified native HTTP completion", err)
	}
	defer response.Body.Close()
	wire, readErr := io.ReadAll(response.Body)
	if readErr != nil || string(wire) != `{"error":"denied"}` || response.StatusCode != http.StatusForbidden || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous Teams read acquired ambient authority or changed native denial")
	}
}

func TestIdentitytestOrganizationMFAMyTeamsRejectsInvalidInputsBeforeHTTP(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.OrganizationMFAMyTeamsRequest)
	}{
		{"missing organization", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.OrganizationID = "" }},
		{"long organization", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.OrganizationID = strings.Repeat("é", 65) }},
		{"invalid UTF8 organization", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.OrganizationID = "private\xff" }},
		{"organization ASCII whitespace", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.OrganizationID = "Original organization" }},
		{"zero limit", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Limit = 0 }},
		{"over limit", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Limit = 101 }},
		{"long cursor", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Cursor = strings.Repeat("a", 129) }},
		{"invalid UTF8 cursor", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Cursor = "private\xff" }},
		{"cursor ASCII whitespace", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Cursor = "Original team" }},
		{"cursor NUL", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Cursor = "Original\x00team" }},
		{"cursor DEL", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Cursor = "Original\x7fteam" }},
		{"unadopted session", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.OrganizationMFAMyTeamsRequest) {
			other := organizationMFAMyTeamsRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("foreign fixture used") }))
			r.Session = other.Session
		}},
		{"nil client", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Client = nil }},
		{"HTTP origin", func(r *identitytest.OrganizationMFAMyTeamsRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"origin path", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.OrganizationMFAMyTeamsRequest) { r.Origin += "?userID=other" }},
		{"unverified TLS", func(r *identitytest.OrganizationMFAMyTeamsRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.OrganizationMFAMyTeamsRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"explicit HTTP2 protocol", func(r *identitytest.OrganizationMFAMyTeamsRequest) {
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = protocols
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := organizationMFAMyTeamsRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid Teams read reached HTTP or returned response")
			}
		})
	}
}

func TestIdentitytestOrganizationMFAMyTeamsLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestOrganizationMFAMyTeams(owner, context.Background(), identitytest.OrganizationMFAMyTeamsRequest{}); response != nil || err == nil {
			t.Fatal("Teams helper accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, nil, identitytest.OrganizationMFAMyTeamsRequest{}); response != nil || err == nil {
		t.Fatal("Teams helper accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, ctx, identitytest.OrganizationMFAMyTeamsRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("Teams helper lost original cancellation")
	}
	var expired identitytest.OrganizationMFAMyTeamsRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = organizationMFAMyTeamsRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("cleaned up fixture reached HTTP") }))
	})
	if response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("Teams helper accepted cleaned-up fixture")
	}
	request := organizationMFAMyTeamsRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.(http.Flusher).Flush(); <-r.Context().Done() }))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOrganizationMFAMyTeams(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("Teams helper cancelled original body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("Teams helper did not bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("Teams cleanup failed to cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("Teams cleanup failed to close response")
	}
}

func TestOrganizationMFAMyTeamsRequestRedactsCustody(t *testing.T) {
	request := identitytest.OrganizationMFAMyTeamsRequest{Client: &http.Client{}, Origin: "private-origin", Session: new(identitytest.SessionFixture), OrganizationID: "private-organization", Limit: 7, Cursor: "private-cursor"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.OrganizationMFAMyTeamsRequest([REDACTED])" {
			t.Fatal("Teams formatting traversed borrowed custody")
		}
	}
	if wire, err := json.Marshal(request); err == nil || len(wire) != 0 {
		t.Fatal("Teams request implicitly exported JSON custody")
	}
	if wire, err := request.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("Teams request implicitly exported text custody")
	}
}

func organizationMFAMyTeamsRequest(t *testing.T, handler http.Handler) identitytest.OrganizationMFAMyTeamsRequest {
	t.Helper()
	// This real TLS fixture proves cookie transport, not completed password/MFA.
	// Actual native composition acceptance remains the Reference owner's test.
	base := inventoryRequest(t, handler)
	return identitytest.OrganizationMFAMyTeamsRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, OrganizationID: "Original-organization", Limit: 1}
}

func assertOrganizationMFAMyTeamsWire(t *testing.T, r *http.Request, organization string, limit uint16, cursor string, signedIn bool) {
	t.Helper()
	query := url.Values{"organizationID": {organization}, "limit": {strconv.FormatUint(uint64(limit), 10)}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/organization/team/list-mine" || r.URL.EscapedPath() != "/v1/organization/team/list-mine" || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery || r.ProtoMajor != 1 {
		t.Error("Teams helper changed canonical scope/query or bodyless HTTP/1 read")
	}
	for _, header := range []string{"Origin", "Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("Teams helper added authority or metadata outside native cookie read")
		}
	}
	if signedIn {
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
			t.Error("Teams helper lost original cookie or adopted replacement")
		}
	} else if len(r.Header.Values("Cookie")) != 0 {
		t.Error("anonymous Teams read borrowed ambient authority")
	}
}
