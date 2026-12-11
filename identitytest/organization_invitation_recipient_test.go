package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationInvitationListMinePreservesNativePageRequest(t *testing.T) {
	for _, test := range []struct {
		name   string
		limit  *uint32
		cursor string
	}{
		{name: "native default"},
		{name: "first bounded page", limit: new(uint32(1))},
		{name: "opaque continuation", limit: new(uint32(200)), cursor: strings.Repeat("Az09_-", 85) + "Az"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != "/v1/organization/invitation/list-mine" || r.ContentLength != 0 {
					t.Error("recipient inbox changed the native bodyless route")
				}
				query := r.URL.Query()
				if test.limit == nil {
					if _, present := query["limit"]; present {
						t.Error("recipient inbox replaced the native omitted limit")
					}
				} else if query.Get("limit") != fmt.Sprint(*test.limit) || len(query["limit"]) != 1 {
					t.Error("recipient inbox changed the explicit native page limit")
				}
				if query.Get("cursor") != test.cursor || len(query) != boolCount(test.limit != nil)+boolCount(test.cursor != "") {
					t.Error("recipient inbox decoded, replaced or supplemented its opaque cursor")
				}
				assertInvitationRecipientBearer(t, r)
				w.Header().Set("X-Native-Outcome", "retained")
				_, _ = io.WriteString(w, `{"invitations":[],"nextCursor":"native_opaque-continuation"}`)
			}))
			t.Cleanup(server.Close)
			base := organizationCreateRequest(t, server)
			jar := &organizationCreateObservedJar{}
			base.Client.Jar = jar
			response, err := identitytest.IdentitytestOrganizationInvitationListMine(t, t.Context(), identitytest.OrganizationInvitationListMineRequest{
				Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, Limit: test.limit, Cursor: test.cursor,
			})
			assertInvitationRecipientResponse(t, response, err, http.StatusOK, `{"invitations":[],"nextCursor":"native_opaque-continuation"}`)
			if calls.Load() != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || base.Client.Jar != jar {
				t.Fatal("recipient inbox repeated IO or accessed caller cookie custody")
			}
		})
	}
}

func TestIdentitytestOrganizationInvitationAcceptPreservesOriginalCommandAndResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/invitation/accept" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("recipient acceptance changed the native route")
				}
				assertInvitationRecipientBearer(t, r)
				var body struct {
					CommandID           identity.CommandID `json:"commandID"`
					OrganizationID      string             `json:"organizationID"`
					InvitationID        string             `json:"invitationID"`
					OrganizationVersion uint64             `json:"organizationVersion"`
					InvitationVersion   uint64             `json:"invitationVersion"`
					Token               string             `json:"token"`
				}
				decoder := json.NewDecoder(r.Body)
				decoder.DisallowUnknownFields()
				if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body.CommandID != "AAAAAAAAAAAAAAAAAAAAAQ" || body.OrganizationID != "Organization-Ö" || body.InvitationID != "Invitation-Ä" || body.OrganizationVersion != ^uint64(0) || body.InvitationVersion != ^uint64(0) || body.Token != strings.Repeat("opaque-private-token_", 4) {
					t.Error("recipient acceptance changed the original native command, versions or proof custody")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Path: "/", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"original-acceptance-outcome"}`)
			}))
			t.Cleanup(server.Close)
			request := invitationRecipientAcceptRequest(t, server)
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			originalTransport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestOrganizationInvitationAccept(t, t.Context(), request)
			assertInvitationRecipientResponse(t, response, err, status, `{"native":"original-acceptance-outcome"}`)
			if response.Request.GetBody != nil || calls.Load() != 1 || len(response.Cookies()) != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != originalTransport {
				t.Fatal("recipient acceptance replayed, changed response custody or mutated caller configuration")
			}
		})
	}
}

func TestIdentitytestOrganizationInvitationListMineKeepsDenialsAndRedirects(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"native-denial"}`)
			}))
			t.Cleanup(server.Close)
			base := organizationCreateRequest(t, server)
			response, err := identitytest.IdentitytestOrganizationInvitationListMine(t, t.Context(), identitytest.OrganizationInvitationListMineRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer})
			assertInvitationRecipientResponse(t, response, err, status, `{"error":"native-denial"}`)
			if calls.Load() != 1 {
				t.Fatal("recipient inbox retried or followed a redirect")
			}
		})
	}
}

func TestIdentitytestOrganizationInvitationAcceptKeepsTokenBoundaries(t *testing.T) {
	for _, size := range []int{32, 4096} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Token               string `json:"token"`
					OrganizationVersion uint64 `json:"organizationVersion"`
					InvitationVersion   uint64 `json:"invitationVersion"`
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Token != strings.Repeat("a", size) || body.OrganizationVersion != 1 || body.InvitationVersion != 1 {
					t.Error("recipient acceptance changed token boundaries or positive versions")
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			t.Cleanup(server.Close)
			request := invitationRecipientAcceptRequest(t, server)
			request.OrganizationVersion, request.InvitationVersion = 1, 1
			request.Token = strings.Repeat("a", size)
			response, err := identitytest.IdentitytestOrganizationInvitationAccept(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
				t.Fatal("recipient token boundary did not preserve the native denial")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestOrganizationInvitationRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OrganizationInvitationAcceptRequest)
	}{
		{"missing client", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Client = nil }},
		{"missing bearer", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Bearer = "" }},
		{"prefixed bearer", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"missing command", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.CommandID = "" }},
		{"zero command", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.CommandID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"malformed command", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.CommandID = "original-command" }},
		{"missing organization", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.OrganizationID = "" }},
		{"oversized organization", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.OrganizationID = strings.Repeat("a", 129) }},
		{"padded invitation", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.InvitationID = " invitation" }},
		{"missing invitation", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.InvitationID = "" }},
		{"invalid identifier encoding", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.InvitationID = "\xff" }},
		{"zero organization version", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.OrganizationVersion = 0 }},
		{"zero invitation version", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.InvitationVersion = 0 }},
		{"short proof", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Token = strings.Repeat("a", 31) }},
		{"oversized proof", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Token = strings.Repeat("a", 4097) }},
		{"invalid proof encoding", func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Token = strings.Repeat("a", 40) + "\xff" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := invitationRecipientAcceptRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestOrganizationInvitationAccept(t, t.Context(), request)
			assertInvitationRecipientInvalid(t, response, err)
		})
	}
	for _, test := range []struct {
		name   string
		limit  *uint32
		cursor string
	}{
		{name: "explicit zero limit", limit: new(uint32(0))},
		{name: "oversized limit", limit: new(uint32(201))},
		{name: "oversized cursor", cursor: strings.Repeat("a", 513)},
		{name: "cursor padding", cursor: "opaque="},
		{name: "cursor separator", cursor: "opaque/continuation"},
		{name: "cursor control", cursor: "opaque\ncontinuation"},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := organizationCreateRequest(t, server)
			response, err := identitytest.IdentitytestOrganizationInvitationListMine(t, t.Context(), identitytest.OrganizationInvitationListMineRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, Limit: test.limit, Cursor: test.cursor})
			assertInvitationRecipientInvalid(t, response, err)
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid recipient input reached IO")
	}
}

func TestIdentitytestOrganizationInvitationRequiresVerifiedLoopbackTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("invalid TLS profile reached IO") }))
	t.Cleanup(server.Close)
	for _, change := range []func(*identitytest.OrganizationInvitationAcceptRequest){
		func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Client.Transport = nil },
		func(r *identitytest.OrganizationInvitationAcceptRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		},
		func(r *identitytest.OrganizationInvitationAcceptRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		},
		func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Origin += "/" },
		func(r *identitytest.OrganizationInvitationAcceptRequest) { r.Origin = "https://foreign.invalid:8443" },
	} {
		request := invitationRecipientAcceptRequest(t, server)
		change(&request)
		response, err := identitytest.IdentitytestOrganizationInvitationAccept(t, t.Context(), request)
		assertInvitationRecipientInvalid(t, response, err)
		response, err = identitytest.IdentitytestOrganizationInvitationListMine(t, t.Context(), identitytest.OrganizationInvitationListMineRequest{Client: request.Client, Origin: request.Origin, Bearer: request.Bearer})
		assertInvitationRecipientInvalid(t, response, err)
	}
}

func TestIdentitytestOrganizationInvitationRequiresLifecycleOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOrganizationInvitationAccept(owner, context.Background(), identitytest.OrganizationInvitationAcceptRequest{})
		assertInvitationRecipientInvalid(t, response, err)
		response, err = identitytest.IdentitytestOrganizationInvitationListMine(owner, context.Background(), identitytest.OrganizationInvitationListMineRequest{})
		assertInvitationRecipientInvalid(t, response, err)
	}
	response, err := identitytest.IdentitytestOrganizationInvitationAccept(t, nil, identitytest.OrganizationInvitationAcceptRequest{})
	assertInvitationRecipientInvalid(t, response, err)
	response, err = identitytest.IdentitytestOrganizationInvitationListMine(t, nil, identitytest.OrganizationInvitationListMineRequest{})
	assertInvitationRecipientInvalid(t, response, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestOrganizationInvitationAccept(t, ctx, identitytest.OrganizationInvitationAcceptRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("recipient acceptance lost original cancellation")
	}
	response, err = identitytest.IdentitytestOrganizationInvitationListMine(t, ctx, identitytest.OrganizationInvitationListMineRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("recipient inbox lost original cancellation")
	}
}

func TestIdentitytestOrganizationInvitationAcceptDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain recipient submission")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestOrganizationInvitationAccept(t, t.Context(), invitationRecipientAcceptRequest(t, server))
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), server.URL) {
		t.Fatal("uncertain recipient submission was replayed or exposed private IO")
	}
}

func TestIdentitytestOrganizationInvitationCleanupClosesResponses(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "native body") }))
	t.Cleanup(server.Close)
	var responses []*http.Response
	t.Run("owned IO", func(t *testing.T) {
		request := invitationRecipientAcceptRequest(t, server)
		accepted, err := identitytest.IdentitytestOrganizationInvitationAccept(t, t.Context(), request)
		if err != nil {
			t.Fatal("acceptance setup failed")
		}
		listed, err := identitytest.IdentitytestOrganizationInvitationListMine(t, t.Context(), identitytest.OrganizationInvitationListMineRequest{Client: request.Client, Origin: request.Origin, Bearer: request.Bearer})
		if err != nil {
			t.Fatal("inbox setup failed")
		}
		responses = []*http.Response{accepted, listed}
	})
	for _, response := range responses {
		if _, err := response.Body.Read(make([]byte, 1)); err == nil {
			t.Fatal("recipient cleanup left its response readable")
		}
	}
}

func TestOrganizationInvitationRecipientRequestsRedactCustody(t *testing.T) {
	list := identitytest.OrganizationInvitationListMineRequest{Origin: "private-origin", Bearer: "private-bearer", Cursor: "private-cursor"}
	accept := identitytest.OrganizationInvitationAcceptRequest{Origin: "private-origin", Bearer: "private-bearer", CommandID: "private-command", OrganizationID: "private-organization", InvitationID: "private-invitation", Token: "private-token"}
	for _, request := range []any{list, &list, accept, &accept} {
		for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
			if strings.Contains(printed, "private") {
				t.Fatal("recipient request formatting exposed custody")
			}
		}
		if body, err := json.Marshal(request); err == nil || strings.Contains(string(body), "private") {
			t.Fatal("recipient request allowed implicit JSON export")
		}
		text := request.(interface{ MarshalText() ([]byte, error) })
		if body, err := text.MarshalText(); err == nil || strings.Contains(string(body), "private") {
			t.Fatal("recipient request allowed implicit text export")
		}
	}
}

func invitationRecipientAcceptRequest(t testing.TB, server *httptest.Server) identitytest.OrganizationInvitationAcceptRequest {
	t.Helper()
	base := organizationCreateRequest(t, server)
	return identitytest.OrganizationInvitationAcceptRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "Organization-Ö", InvitationID: "Invitation-Ä", OrganizationVersion: ^uint64(0), InvitationVersion: ^uint64(0), Token: strings.Repeat("opaque-private-token_", 4)}
}

func assertInvitationRecipientBearer(t testing.TB, request *http.Request) {
	t.Helper()
	if request.Header.Get("Authorization") != "Bearer "+organizationCreateBearer || len(request.Header.Values("Authorization")) != 1 || len(request.Header.Values("Idempotency-Key")) != 0 || len(request.Cookies()) != 0 || len(request.Header.Values("X-CSRF-Token")) != 0 || len(request.Header.Values("Origin")) != 0 {
		t.Error("recipient operation changed explicit bearer custody or introduced alternate authority")
	}
}

func assertInvitationRecipientResponse(t testing.TB, response *http.Response, err error, status int, expected string) {
	t.Helper()
	if err != nil || response == nil {
		t.Fatal("recipient operation did not return its native response")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(response.Body)
	deadline, bounded := response.Request.Context().Deadline()
	if readErr != nil || response.StatusCode != status || string(body) != expected || response.Header.Get("X-Native-Outcome") != "retained" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
		t.Fatal("recipient operation consumed or reclassified the native response or lost verified bounded IO")
	}
}

func assertInvitationRecipientInvalid(t testing.TB, response *http.Response, err error) {
	t.Helper()
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("invalid recipient operation input was accepted")
	}
}

func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}
