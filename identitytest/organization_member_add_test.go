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

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationMemberAddKeepsExactIntentAndResponse(t *testing.T) {
	for _, test := range []struct {
		name          string
		role          string
		memberVersion uint64
		status        int
	}{
		{name: "first admission", role: "member", memberVersion: 0, status: http.StatusOK},
		{name: "readmission conflict", role: "administrator", memberVersion: 9, status: http.StatusConflict},
		{name: "owner redirect", role: "owner", memberVersion: ^uint64(0) - 1, status: http.StatusTemporaryRedirect},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/member/add" || r.URL.RawQuery != "" ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer ||
					len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Idempotency-Key") != "member-add-original" || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("received a different membership operation or original custody")
				}
				if len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("Origin") != "" {
					t.Error("membership admission introduced browser authority")
				}
				var body struct {
					OrganizationID      string  `json:"organizationID"`
					UserID              string  `json:"userID"`
					Role                string  `json:"role"`
					OrganizationVersion *uint64 `json:"organizationVersion"`
					MemberVersion       *uint64 `json:"memberVersion"`
				}
				decoder := json.NewDecoder(r.Body)
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(&body); err != nil || body.OrganizationID != "Organization-Ö" || body.UserID != "User-Ä" || body.Role != test.role ||
					body.OrganizationVersion == nil || *body.OrganizationVersion != ^uint64(0)-1 || body.MemberVersion == nil || *body.MemberVersion != test.memberVersion {
					t.Error("received a different membership intent or omitted the first-admission zero version")
				}
				if decoder.Decode(new(any)) != io.EOF {
					t.Error("membership admission sent more than one native JSON object")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, `{"native":"membership-outcome"}`)
			}))
			t.Cleanup(server.Close)
			base := organizationCreateRequest(t, server)
			jar := &organizationCreateObservedJar{}
			base.Client.Jar = jar
			request := identitytest.OrganizationMemberAddRequest{
				Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-Ö", UserID: "User-Ä", Role: test.role,
				OrganizationVersion: ^uint64(0) - 1, MemberVersion: test.memberVersion, RequestKey: "member-add-original",
			}
			response, err := identitytest.IdentitytestOrganizationMemberAdd(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("fixture did not return the native membership response")
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != test.status || string(body) != `{"native":"membership-outcome"}` || response.Header.Get("X-Native-Outcome") != "retained" ||
				response.Request.URL.String() != server.URL+"/v1/organization/member/add" || response.Request.GetBody != nil || calls.Load() != 1 {
				t.Fatal("fixture consumed, replayed or reclassified the native membership response")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || base.Client.Jar != jar {
				t.Fatal("membership admission accessed or replaced caller cookie custody")
			}
		})
	}
}

func TestIdentitytestOrganizationMemberAddRejectsInvalidNativeInputs(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OrganizationMemberAddRequest)
	}{
		{"no client", func(r *identitytest.OrganizationMemberAddRequest) { r.Client = nil }},
		{"no bearer", func(r *identitytest.OrganizationMemberAddRequest) { r.Bearer = "" }},
		{"no request key", func(r *identitytest.OrganizationMemberAddRequest) { r.RequestKey = "" }},
		{"no organization", func(r *identitytest.OrganizationMemberAddRequest) { r.OrganizationID = "" }},
		{"oversized organization", func(r *identitytest.OrganizationMemberAddRequest) { r.OrganizationID = strings.Repeat("o", 129) }},
		{"padded organization", func(r *identitytest.OrganizationMemberAddRequest) { r.OrganizationID = " Organization-A" }},
		{"invalid UTF-8 organization", func(r *identitytest.OrganizationMemberAddRequest) { r.OrganizationID = "\xff" }},
		{"no user", func(r *identitytest.OrganizationMemberAddRequest) { r.UserID = "" }},
		{"oversized user", func(r *identitytest.OrganizationMemberAddRequest) { r.UserID = strings.Repeat("u", 129) }},
		{"padded user", func(r *identitytest.OrganizationMemberAddRequest) { r.UserID = "User-A " }},
		{"invalid UTF-8 user", func(r *identitytest.OrganizationMemberAddRequest) { r.UserID = "\xff" }},
		{"no role", func(r *identitytest.OrganizationMemberAddRequest) { r.Role = "" }},
		{"unknown role", func(r *identitytest.OrganizationMemberAddRequest) { r.Role = "custom-role" }},
		{"zero organization version", func(r *identitytest.OrganizationMemberAddRequest) { r.OrganizationVersion = 0 }},
		{"overflow organization version", func(r *identitytest.OrganizationMemberAddRequest) { r.OrganizationVersion = ^uint64(0) }},
		{"overflow member version", func(r *identitytest.OrganizationMemberAddRequest) { r.MemberVersion = ^uint64(0) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := organizationCreateRequest(t, server)
			request := identitytest.OrganizationMemberAddRequest{
				Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-A", UserID: "User-A", Role: "member",
				OrganizationVersion: 1, MemberVersion: 0, RequestKey: "member-add-original",
			}
			test.change(&request)
			response, err := identitytest.IdentitytestOrganizationMemberAdd(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("an invalid native membership input was accepted")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("an invalid native membership input reached the service")
	}
}

func TestIdentitytestOrganizationMemberAddRequiresLifecycleOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOrganizationMemberAdd(owner, context.Background(), identitytest.OrganizationMemberAddRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("membership admission accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestOrganizationMemberAdd(t, nil, identitytest.OrganizationMemberAddRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("membership admission accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestOrganizationMemberAdd(t, ctx, identitytest.OrganizationMemberAddRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("membership admission lost original cancellation")
	}
}

func TestOrganizationMemberAddRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.OrganizationMemberAddRequest{
		Origin: "https://private.invalid:8443", Bearer: "private-bearer", OrganizationID: "private-organization", UserID: "private-user", Role: "private-role", RequestKey: "private-key",
	}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("membership request formatting disclosed original inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("membership request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("membership request allowed implicit text export")
	}
}
