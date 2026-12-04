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

func TestIdentitytestOrganizationMemberRemoveKeepsExactNaturalIntentAndResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusConflict, http.StatusServiceUnavailable, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/member/remove" || r.URL.RawQuery != "" ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer ||
					len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Idempotency-Key")) != 0 {
					t.Error("member removal changed native transport or introduced a forbidden request key")
				}
				if len(r.Cookies()) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("Origin")) != 0 {
					t.Error("member removal introduced browser authority")
				}
				var body struct {
					OrganizationID      string  `json:"organizationID"`
					UserID              string  `json:"userID"`
					OrganizationVersion *uint64 `json:"organizationVersion"`
					MemberVersion       *uint64 `json:"memberVersion"`
				}
				decoder := json.NewDecoder(r.Body)
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(&body); err != nil || body.OrganizationID != "Organization-Ö" || body.UserID != "User-Ä" ||
					body.OrganizationVersion == nil || *body.OrganizationVersion != ^uint64(0)-1 || body.MemberVersion == nil || *body.MemberVersion != ^uint64(0)-1 {
					t.Error("member removal changed one of the four original exact-version fields")
				}
				if decoder.Decode(new(any)) != io.EOF {
					t.Error("member removal sent more than one native JSON object")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Path: "/", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"removal-outcome"}`)
			}))
			t.Cleanup(server.Close)
			request := organizationMemberRemoveRequest(t, server)
			request.OrganizationID, request.UserID = "Organization-Ö", "User-Ä"
			request.OrganizationVersion, request.MemberVersion = ^uint64(0)-1, ^uint64(0)-1
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestOrganizationMemberRemove(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("fixture did not return the native removal response")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != status || string(body) != `{"native":"removal-outcome"}` || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 ||
				response.Request.URL.String() != server.URL+"/v1/organization/member/remove" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("fixture consumed, reconstructed or reclassified the native removal response")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 {
				t.Fatal("member removal lost its IO bound or made an uncertain sent body replayable")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("member removal accessed cookie custody or changed caller configuration")
			}
		})
	}
}

func TestIdentitytestOrganizationMemberRemoveRejectsInvalidNativeInputs(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OrganizationMemberRemoveRequest)
	}{
		{"no client", func(r *identitytest.OrganizationMemberRemoveRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.OrganizationMemberRemoveRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.OrganizationMemberRemoveRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.OrganizationMemberRemoveRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.OrganizationMemberRemoveRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.OrganizationMemberRemoveRequest) { r.Origin = "https://example.invalid:8443" }},
		{"origin path", func(r *identitytest.OrganizationMemberRemoveRequest) { r.Origin += "/" }},
		{"no bearer", func(r *identitytest.OrganizationMemberRemoveRequest) { r.Bearer = "" }},
		{"prefixed bearer", func(r *identitytest.OrganizationMemberRemoveRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"no organization", func(r *identitytest.OrganizationMemberRemoveRequest) { r.OrganizationID = "" }},
		{"oversized organization", func(r *identitytest.OrganizationMemberRemoveRequest) { r.OrganizationID = strings.Repeat("o", 129) }},
		{"padded organization", func(r *identitytest.OrganizationMemberRemoveRequest) { r.OrganizationID = " Organization-A" }},
		{"invalid UTF-8 organization", func(r *identitytest.OrganizationMemberRemoveRequest) { r.OrganizationID = "\xff" }},
		{"no user", func(r *identitytest.OrganizationMemberRemoveRequest) { r.UserID = "" }},
		{"oversized user", func(r *identitytest.OrganizationMemberRemoveRequest) { r.UserID = strings.Repeat("u", 129) }},
		{"padded user", func(r *identitytest.OrganizationMemberRemoveRequest) { r.UserID = "User-A " }},
		{"invalid UTF-8 user", func(r *identitytest.OrganizationMemberRemoveRequest) { r.UserID = "\xff" }},
		{"zero organization version", func(r *identitytest.OrganizationMemberRemoveRequest) { r.OrganizationVersion = 0 }},
		{"overflow organization version", func(r *identitytest.OrganizationMemberRemoveRequest) { r.OrganizationVersion = ^uint64(0) }},
		{"zero member version", func(r *identitytest.OrganizationMemberRemoveRequest) { r.MemberVersion = 0 }},
		{"overflow member version", func(r *identitytest.OrganizationMemberRemoveRequest) { r.MemberVersion = ^uint64(0) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := organizationMemberRemoveRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestOrganizationMemberRemove(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("an invalid native removal input was accepted")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("an invalid native removal input reached the service")
	}
}

func TestIdentitytestOrganizationMemberRemoveRequiresLifecycleOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOrganizationMemberRemove(owner, context.Background(), identitytest.OrganizationMemberRemoveRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("member removal accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestOrganizationMemberRemove(t, nil, identitytest.OrganizationMemberRemoveRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("member removal accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestOrganizationMemberRemove(t, ctx, identitytest.OrganizationMemberRemoveRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("member removal lost original cancellation")
	}
}

func TestIdentitytestOrganizationMemberRemoveResponseCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("caller owns original body until cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOrganizationMemberRemove(t, context.Background(), organizationMemberRemoveRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("member removal canceled the response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel member removal response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the credential-bearing removal response")
	}
}

func TestIdentitytestOrganizationMemberRemoveDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain removal submission")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	request := organizationMemberRemoveRequest(t, server)
	response, err := identitytest.IdentitytestOrganizationMemberRemove(t, t.Context(), request)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), organizationCreateBearer) || strings.Contains(err.Error(), server.URL) {
		t.Fatal("uncertain removal was retried or disclosed transport custody")
	}
}

func TestOrganizationMemberRemoveRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.OrganizationMemberRemoveRequest{
		Origin: "https://private.invalid:8443", Bearer: "private-bearer", OrganizationID: "private-organization", UserID: "private-user",
	}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("member removal formatting disclosed original inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("member removal allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("member removal allowed implicit text export")
	}
}

func organizationMemberRemoveRequest(t testing.TB, server *httptest.Server) identitytest.OrganizationMemberRemoveRequest {
	t.Helper()
	base := organizationCreateRequest(t, server)
	return identitytest.OrganizationMemberRemoveRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
		OrganizationID: "Organization-A", UserID: "User-A", OrganizationVersion: 3, MemberVersion: 1}
}
