package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationRoleMutationPreservesExactWireAndNativeResponse(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusConflict, http.StatusServiceUnavailable, http.StatusTemporaryRedirect} {
			t.Run(fmt.Sprintf("%s/status-%d", operation, status), func(t *testing.T) {
				t.Parallel()
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/role/"+operation || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer || len(r.Header.Values("Authorization")) != 1 {
						t.Error("role mutation changed its selected route or original bearer")
					}
					if len(r.Cookies()) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("Origin")) != 0 {
						t.Error("role mutation introduced browser authority")
					}
					if operation == "delete" {
						if len(r.Header.Values("Idempotency-Key")) != 0 {
							t.Error("terminal role deletion invented keyed replay")
						}
					} else if r.Header.Get("Idempotency-Key") != "role-original-key" || len(r.Header.Values("Idempotency-Key")) != 1 {
						t.Error("role mutation changed its original request key")
					}
					want := map[string]any{"organizationID": "Organization-Ö", "roleID": "Role-Ä", "organizationVersion": float64(7)}
					if operation != "create" {
						want["roleVersion"] = float64(3)
					}
					if operation != "delete" {
						want["name"] = "Original reader Ö"
						want["statements"] = []any{
							map[string]any{"permissionID": "document-read", "resourceID": "document-Ä", "effect": "allow"},
							map[string]any{"permissionID": "document-read", "resourceID": "document-Ä", "effect": "deny"},
						}
					}
					var body map[string]any
					decoder := json.NewDecoder(r.Body)
					if decoder.Decode(&body) != nil || !reflect.DeepEqual(body, want) || decoder.Decode(new(any)) != io.EOF {
						t.Error("role mutation changed exact versions, statement order or native fields")
					}
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.Header().Set("X-Native-Outcome", "retained")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, `{"native":"original-role-outcome"}`)
				}))
				t.Cleanup(server.Close)
				base := organizationCreateRequest(t, server)
				jar := &organizationCreateObservedJar{}
				base.Client.Jar = jar
				transport := base.Client.Transport
				for range 2 {
					response, err := organizationRoleMutation(t, t.Context(), operation, base, 7, 3, roleStatements())
					if err != nil || response == nil {
						t.Fatal("role mutation did not return its native response")
					}
					body, readErr := io.ReadAll(response.Body)
					closeErr := response.Body.Close()
					if readErr != nil || closeErr != nil || string(body) != `{"native":"original-role-outcome"}` || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || response.Request.GetBody != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
						t.Fatal("role mutation consumed, replayed or reclassified the native response")
					}
				}
				if calls.Load() != 2 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || base.Client.Jar != jar || base.Client.Transport != transport {
					t.Fatal("role mutation did not preserve caller-initiated retry or caller configuration")
				}
			})
		}
	}
}

func TestIdentitytestOrganizationRoleMutationKeepsEmptyReplacementExplicit(t *testing.T) {
	for _, operation := range []string{"create", "update"} {
		for _, statements := range [][]identitytest.OrganizationRoleStatement{nil, {}} {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&body) != nil || string(body["statements"]) != "[]" {
					t.Error("empty role statements must be an explicit empty array, never omitted or null")
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(server.Close)
			base := organizationCreateRequest(t, server)
			response, err := organizationRoleMutation(t, t.Context(), operation, base, 7, 3, statements)
			if err != nil || response == nil {
				server.Close()
				t.Fatal("empty role intent was not sent")
			}
			_ = response.Body.Close()
			server.Close()
		}
	}
}

func TestIdentitytestOrganizationRoleMutationRejectsInvalidNativeIntent(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, change := range []struct {
		name  string
		apply func(*identitytest.OrganizationRoleCreateRequest)
	}{
		{"no organization", func(r *identitytest.OrganizationRoleCreateRequest) { r.OrganizationID = "" }},
		{"oversized organization", func(r *identitytest.OrganizationRoleCreateRequest) { r.OrganizationID = strings.Repeat("o", 129) }},
		{"no role", func(r *identitytest.OrganizationRoleCreateRequest) { r.RoleID = "" }},
		{"oversized role", func(r *identitytest.OrganizationRoleCreateRequest) { r.RoleID = strings.Repeat("r", 129) }},
		{"static owner role", func(r *identitytest.OrganizationRoleCreateRequest) { r.RoleID = "owner" }},
		{"static administrator role", func(r *identitytest.OrganizationRoleCreateRequest) { r.RoleID = "administrator" }},
		{"static member role", func(r *identitytest.OrganizationRoleCreateRequest) { r.RoleID = "member" }},
		{"no name", func(r *identitytest.OrganizationRoleCreateRequest) { r.Name = "" }},
		{"oversized name", func(r *identitytest.OrganizationRoleCreateRequest) { r.Name = strings.Repeat("n", 257) }},
		{"padded name", func(r *identitytest.OrganizationRoleCreateRequest) { r.Name = " Original reader " }},
		{"no request key", func(r *identitytest.OrganizationRoleCreateRequest) { r.RequestKey = "" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			base := organizationCreateRequest(t, server)
			request := identitytest.OrganizationRoleCreateRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-A", RoleID: "Reader", OrganizationVersion: 7, Name: "Original reader", Statements: roleStatements(), RequestKey: "role-original-key"}
			change.apply(&request)
			response, err := identitytest.IdentitytestOrganizationRoleCreate(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("role creation accepted invalid native intent")
			}
			response, err = identitytest.IdentitytestOrganizationRoleUpdate(t, t.Context(), identitytest.OrganizationRoleUpdateRequest{Client: request.Client, Origin: request.Origin, Bearer: request.Bearer, OrganizationID: request.OrganizationID, RoleID: request.RoleID, OrganizationVersion: 7, RoleVersion: 3, Name: request.Name, Statements: request.Statements, RequestKey: request.RequestKey})
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("role replacement accepted invalid native intent")
			}
			if strings.Contains(change.name, "organization") || strings.Contains(change.name, "role") {
				response, err = identitytest.IdentitytestOrganizationRoleDelete(t, t.Context(), identitytest.OrganizationRoleDeleteRequest{Client: request.Client, Origin: request.Origin, Bearer: request.Bearer, OrganizationID: request.OrganizationID, RoleID: request.RoleID, OrganizationVersion: 7, RoleVersion: 3})
				if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
					t.Fatal("role retirement accepted invalid native selectors")
				}
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid native role intent reached the network")
	}
}

func TestIdentitytestOrganizationRoleMutationRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, operation := range []string{"create", "update", "delete"} {
		for _, change := range []struct {
			name  string
			apply func(*identitytest.OrganizationCreateRequest)
		}{
			{"no client", func(r *identitytest.OrganizationCreateRequest) { r.Client = nil }},
			{"no bearer", func(r *identitytest.OrganizationCreateRequest) { r.Bearer = "" }},
			{"foreign origin", func(r *identitytest.OrganizationCreateRequest) { r.Origin = "https://foreign.invalid:8443" }},
			{"unverified TLS", func(r *identitytest.OrganizationCreateRequest) {
				r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
			}},
		} {
			t.Run(operation+"/"+change.name, func(t *testing.T) {
				base := organizationCreateRequest(t, server)
				change.apply(&base)
				response, err := organizationRoleMutation(t, t.Context(), operation, base, 7, 3, roleStatements())
				if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
					t.Fatal("role mutation accepted invalid custody")
				}
			})
		}
		for _, versions := range [][2]uint64{{0, 3}, {^uint64(0), 3}, {7, 0}, {7, ^uint64(0)}} {
			if operation == "create" && versions[1] != 3 {
				continue
			}
			base := organizationCreateRequest(t, server)
			response, err := organizationRoleMutation(t, t.Context(), operation, base, versions[0], versions[1], roleStatements())
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("role mutation accepted invalid expected versions")
			}
		}
	}
	for _, operation := range []string{"create", "update"} {
		for _, statements := range [][]identitytest.OrganizationRoleStatement{
			{{PermissionID: "", ResourceID: "document-a", Effect: "allow"}},
			{{PermissionID: "document-read", ResourceID: "", Effect: "allow"}},
			{{PermissionID: "document-read", ResourceID: "document-a", Effect: ""}},
			{roleStatements()[0], roleStatements()[0]},
			make([]identitytest.OrganizationRoleStatement, 65),
		} {
			base := organizationCreateRequest(t, server)
			response, err := organizationRoleMutation(t, t.Context(), operation, base, 7, 3, statements)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("role mutation accepted invalid statement syntax")
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid role mutation reached the network")
	}
}

func TestIdentitytestOrganizationRoleMutationOwnsCancellationAndDoesNotReplayUncertainIO(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		t.Run(operation, func(t *testing.T) {
			var absent *testing.T
			for _, owner := range []testing.TB{nil, absent} {
				response, err := organizationRoleMutation(owner, context.Background(), operation, identitytest.OrganizationCreateRequest{}, 7, 3, nil)
				if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
					t.Fatal("role mutation accepted absent lifecycle ownership")
				}
			}
			response, err := organizationRoleMutation(t, nil, operation, identitytest.OrganizationCreateRequest{}, 7, 3, nil)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("role mutation accepted absent context ownership")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			response, err = organizationRoleMutation(t, ctx, operation, identitytest.OrganizationCreateRequest{}, 7, 3, nil)
			if response != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("role mutation lost original context cancellation")
			}
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not exercise uncertain role submission")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			base := organizationCreateRequest(t, server)
			response, err = organizationRoleMutation(t, t.Context(), operation, base, 7, 3, roleStatements())
			if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 {
				t.Fatal("uncertain role submission was retried or lost native transport failure")
			}
		})
	}
}

func TestOrganizationRoleMutationRequestsRedactCustody(t *testing.T) {
	for _, request := range []interface{ MarshalText() ([]byte, error) }{
		identitytest.OrganizationRoleCreateRequest{Origin: "private-origin", Bearer: "private-bearer", OrganizationID: "private-org", RoleID: "private-role", Name: "private-name", RequestKey: "private-key", Statements: roleStatements()},
		identitytest.OrganizationRoleUpdateRequest{Origin: "private-origin", Bearer: "private-bearer", OrganizationID: "private-org", RoleID: "private-role", Name: "private-name", RequestKey: "private-key", Statements: roleStatements()},
		identitytest.OrganizationRoleDeleteRequest{Origin: "private-origin", Bearer: "private-bearer", OrganizationID: "private-org", RoleID: "private-role"},
	} {
		for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
			if strings.Contains(printed, "private") {
				t.Fatal("role request formatting disclosed custody")
			}
		}
		if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("role request allowed implicit JSON export")
		}
		if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("role request allowed implicit text export")
		}
	}
}

func roleStatements() []identitytest.OrganizationRoleStatement {
	return []identitytest.OrganizationRoleStatement{
		{PermissionID: "document-read", ResourceID: "document-Ä", Effect: "allow"},
		{PermissionID: "document-read", ResourceID: "document-Ä", Effect: "deny"},
	}
}

func organizationRoleMutation(owner testing.TB, ctx context.Context, operation string, base identitytest.OrganizationCreateRequest, organizationVersion, roleVersion uint64, statements []identitytest.OrganizationRoleStatement) (*http.Response, error) {
	switch operation {
	case "create":
		return identitytest.IdentitytestOrganizationRoleCreate(owner, ctx, identitytest.OrganizationRoleCreateRequest{
			Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-Ö", RoleID: "Role-Ä", OrganizationVersion: organizationVersion, Name: "Original reader Ö", Statements: statements, RequestKey: "role-original-key",
		})
	case "update":
		return identitytest.IdentitytestOrganizationRoleUpdate(owner, ctx, identitytest.OrganizationRoleUpdateRequest{
			Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-Ö", RoleID: "Role-Ä", OrganizationVersion: organizationVersion, RoleVersion: roleVersion, Name: "Original reader Ö", Statements: statements, RequestKey: "role-original-key",
		})
	case "delete":
		return identitytest.IdentitytestOrganizationRoleDelete(owner, ctx, identitytest.OrganizationRoleDeleteRequest{
			Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-Ö", RoleID: "Role-Ä", OrganizationVersion: organizationVersion, RoleVersion: roleVersion,
		})
	default:
		panic("unknown test role operation")
	}
}
