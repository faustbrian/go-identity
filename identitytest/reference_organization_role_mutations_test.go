package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// The existing Reference role journey supplies its original authorized bearer
// and exact intent through private stdin. Each finite child commits one phase
// and explicitly retries it; native permission/state/history checks remain in
// the parent journey, before that journey recovers the original outcome.
func TestReferenceOrganizationRoleMutationsLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_ROLE_MUTATIONS_STDIN") != "1" {
		t.Skip("no isolated Reference role mutation fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, Bearer, UserID, TenantID, Operation, RequestKey string
		Intent                                                               json.RawMessage
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 32768 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF || fixture.Bearer == "" || fixture.UserID == "" || fixture.TenantID == "" {
		t.Fatal("invalid private native role mutation fixture")
	}
	defer clear(fixture.Intent)
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native role mutation loopback trust")
	}
	var intent struct {
		OrganizationID      string                                   `json:"organizationID"`
		RoleID              string                                   `json:"roleID"`
		OrganizationVersion uint64                                   `json:"organizationVersion"`
		RoleVersion         uint64                                   `json:"roleVersion"`
		Name                string                                   `json:"name"`
		Statements          []identitytest.OrganizationRoleStatement `json:"statements"`
	}
	decoder = json.NewDecoder(bytes.NewReader(fixture.Intent))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&intent) != nil || decoder.Decode(new(any)) != io.EOF || intent.OrganizationID == "" || intent.RoleID == "" || intent.OrganizationVersion == 0 {
		t.Fatal("invalid original native role intent")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(fixture.Intent, &fields) != nil {
		t.Fatal("invalid original native role fields")
	}
	statements := []identitytest.OrganizationRoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: "allow"}}
	switch fixture.Operation {
	case "create":
		if fixture.RequestKey != "roles-create" || len(fields) != 5 || intent.RoleVersion != 0 || intent.OrganizationVersion != 2 || intent.Name != "Reader" || !reflect.DeepEqual(intent.Statements, statements) {
			t.Fatal("role creation must retain the original journey key and complete intent")
		}
	case "update":
		statements = append(statements, identitytest.OrganizationRoleStatement{PermissionID: "document-read", ResourceID: "one", Effect: "deny"})
		if fixture.RequestKey != "roles-update" || len(fields) != 6 || intent.RoleVersion != 1 || intent.Name != "Denied reader" || !reflect.DeepEqual(intent.Statements, statements) {
			t.Fatal("role replacement must retain exact versions and ordered deny replacement")
		}
	case "delete":
		if fixture.RequestKey != "" || len(fields) != 4 || intent.RoleVersion != 2 || intent.Name != "" || intent.Statements != nil {
			t.Fatal("terminal role deletion must retain only its four native selectors")
		}
	default:
		t.Fatal("unsupported native role mutation phase")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	type outcome struct {
		Committed      bool               `json:"committed"`
		CommitOutcome  string             `json:"commitOutcome"`
		CommandID      identity.CommandID `json:"commandID"`
		OrganizationID string             `json:"organizationID"`
		MemberID       string             `json:"memberID"`
		BeforeVersion  uint64             `json:"beforeVersion"`
		AfterVersion   uint64             `json:"afterVersion"`
		Error          string             `json:"error"`
		Recovery       *struct {
			CommandID     identity.CommandID `json:"commandID"`
			TenantID      string             `json:"tenantID"`
			UserID        string             `json:"userID"`
			ActorID       string             `json:"actorID"`
			ActorKind     string             `json:"actorKind"`
			OperationID   string             `json:"operationID"`
			RecordID      string             `json:"recordID"`
			PolicyID      string             `json:"policyID"`
			PolicyVersion uint64             `json:"policyVersion"`
			SchemaID      string             `json:"schemaID"`
			SchemaVersion uint32             `json:"schemaVersion"`
			CorrelationID string             `json:"correlationID"`
		} `json:"recovery"`
	}
	mutate := func() outcome {
		t.Helper()
		var response *http.Response
		var err error
		switch fixture.Operation {
		case "create":
			response, err = identitytest.IdentitytestOrganizationRoleCreate(t, ctx, identitytest.OrganizationRoleCreateRequest{
				Client: client, Origin: fixture.Origin, Bearer: fixture.Bearer, OrganizationID: intent.OrganizationID, RoleID: intent.RoleID,
				OrganizationVersion: intent.OrganizationVersion, Name: intent.Name, Statements: intent.Statements, RequestKey: fixture.RequestKey,
			})
		case "update":
			response, err = identitytest.IdentitytestOrganizationRoleUpdate(t, ctx, identitytest.OrganizationRoleUpdateRequest{
				Client: client, Origin: fixture.Origin, Bearer: fixture.Bearer, OrganizationID: intent.OrganizationID, RoleID: intent.RoleID,
				OrganizationVersion: intent.OrganizationVersion, RoleVersion: intent.RoleVersion, Name: intent.Name, Statements: intent.Statements, RequestKey: fixture.RequestKey,
			})
		case "delete":
			response, err = identitytest.IdentitytestOrganizationRoleDelete(t, ctx, identitytest.OrganizationRoleDeleteRequest{
				Client: client, Origin: fixture.Origin, Bearer: fixture.Bearer, OrganizationID: intent.OrganizationID, RoleID: intent.RoleID,
				OrganizationVersion: intent.OrganizationVersion, RoleVersion: intent.RoleVersion,
			})
		}
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native role mutation did not return its original response")
		}
		defer response.Body.Close()
		request := response.Request
		if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != fixture.Origin+"/v1/organization/role/"+fixture.Operation || request.Method != http.MethodPost ||
			request.GetBody != nil || len(request.Cookies()) != 0 || request.Header.Get("Authorization") != "Bearer "+fixture.Bearer || len(request.Header.Values("Authorization")) != 1 || request.Header.Get("Content-Type") != "application/json" ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("native role mutation lost original authority or response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-CSRF-Token", "X-API-Key"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("native role mutation introduced authority outside the bearer profile")
			}
		}
		if fixture.RequestKey == "" && len(request.Header.Values("Idempotency-Key")) != 0 || fixture.RequestKey != "" &&
			(request.Header.Get("Idempotency-Key") != fixture.RequestKey || len(request.Header.Values("Idempotency-Key")) != 1) {
			t.Fatal("native role mutation changed keyed or natural recovery custody")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		defer clear(body)
		if err != nil || len(body) > 16384 || bytes.Contains(body, []byte(fixture.Bearer)) {
			t.Fatal("native role mutation returned an invalid bounded credential-free result")
		}
		var result outcome
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || !result.Committed || result.CommitOutcome != "committed" || result.Error != "" ||
			result.OrganizationID != intent.OrganizationID || result.MemberID != "" || result.BeforeVersion != intent.OrganizationVersion || result.AfterVersion != intent.OrganizationVersion+1 || result.Recovery == nil ||
			result.Recovery.CommandID != result.CommandID || result.Recovery.UserID != fixture.UserID || result.Recovery.TenantID != fixture.TenantID || result.Recovery.OperationID != "identity.organization.role."+fixture.Operation {
			t.Fatal("native role mutation did not retain the exact original committed actor and version receipt")
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
			t.Fatal("native role mutation did not retain its canonical native command")
		}
		return result
	}
	original, repeated := mutate(), mutate()
	if !reflect.DeepEqual(original, repeated) {
		t.Fatal("explicit same-intent retry did not retain the complete original native outcome")
	}
	t.Log("identitytest original-bearer role mutation verified")
}
