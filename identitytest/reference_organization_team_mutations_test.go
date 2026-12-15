package identitytest_test

import (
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

// TestReferenceOrganizationTeamMutationsLoopback performs one phase of the
// existing genuine Team CRUD journey. The host retains the native binding
// between create and update and invokes this child only at each original write.
func TestReferenceOrganizationTeamMutationsLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_TEAM_MUTATIONS_STDIN") != "1" {
		t.Skip("no isolated Reference team mutation fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, Bearer, TenantID, UserID string
		OrganizationID, TeamID, Operation             string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &fixture) != nil ||
		fixture.Bearer == "" || fixture.TenantID == "" || fixture.UserID == "" || fixture.OrganizationID == "" || fixture.TeamID == "" {
		t.Fatal("invalid private native team mutation fixture")
	}
	var orgVersion, teamVersion uint64
	var name, key string
	switch fixture.Operation {
	case "create":
		orgVersion, name, key = 2, "First name", "crud-create"
	case "update":
		orgVersion, teamVersion, name, key = 4, 2, "Renamed team", "crud-rename"
	case "delete":
		orgVersion, teamVersion = 5, 3
	default:
		t.Fatal("unknown native team mutation fixture phase")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native team mutation loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	invoke := func() (*http.Response, error) {
		switch fixture.Operation {
		case "create":
			return identitytest.IdentitytestOrganizationTeamCreate(t, ctx, identitytest.OrganizationTeamCreateRequest{
				Client: client, Origin: origin.String(), Bearer: fixture.Bearer, OrganizationID: fixture.OrganizationID,
				TeamID: fixture.TeamID, OrganizationVersion: orgVersion, Name: name, RequestKey: key,
			})
		case "update":
			return identitytest.IdentitytestOrganizationTeamUpdate(t, ctx, identitytest.OrganizationTeamUpdateRequest{
				Client: client, Origin: origin.String(), Bearer: fixture.Bearer, OrganizationID: fixture.OrganizationID,
				TeamID: fixture.TeamID, OrganizationVersion: orgVersion, TeamVersion: teamVersion, Name: name, RequestKey: key,
			})
		default:
			return identitytest.IdentitytestOrganizationTeamDelete(t, ctx, identitytest.OrganizationTeamDeleteRequest{
				Client: client, Origin: origin.String(), Bearer: fixture.Bearer, OrganizationID: fixture.OrganizationID,
				TeamID: fixture.TeamID, OrganizationVersion: orgVersion, TeamVersion: teamVersion,
			})
		}
	}
	type recoveryScope struct {
		CommandID, TenantID, UserID, ActorID, ActorKind string
		OperationID, RecordID, PolicyID, SchemaID       string
		PolicyVersion                                   uint64
		SchemaVersion                                   uint32
		CorrelationID                                   string
	}
	type nativeOutcome struct {
		Committed                       bool
		CommitOutcome, CommandID        string
		OrganizationID, MemberID, Error string
		BeforeVersion, AfterVersion     uint64
		Recovery                        *recoveryScope
	}
	perform := func() nativeOutcome {
		t.Helper()
		response, err := invoke()
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("published team mutation helper did not return the original native response")
		}
		defer response.Body.Close()
		request := response.Request
		if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/team/"+fixture.Operation ||
			request.Method != http.MethodPost || request.ContentLength <= 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			request.Header.Get("Authorization") != "Bearer "+fixture.Bearer || len(request.Header.Values("Authorization")) != 1 ||
			request.Header.Get("Content-Type") != "application/json" || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("team mutation lost verified native request/response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-API-Key", "X-CSRF-Token"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("team mutation introduced alternate browser or API authority")
			}
		}
		if key == "" && len(request.Header.Values("Idempotency-Key")) != 0 || key != "" &&
			(request.Header.Get("Idempotency-Key") != key || len(request.Header.Values("Idempotency-Key")) != 1) {
			t.Fatal("team mutation changed the original native key or unkeyed terminal policy")
		}
		var result nativeOutcome
		if readReferenceConsumerJSON(response, &result) != nil || !result.Committed || result.CommitOutcome != "committed" ||
			result.OrganizationID != fixture.OrganizationID || result.MemberID != "" || result.Error != "" ||
			result.BeforeVersion != orgVersion || result.AfterVersion != orgVersion+1 || result.Recovery == nil {
			t.Fatal("team mutation did not return the exact committed native organization transition")
		}
		scope := result.Recovery
		if _, err := identity.ParseCommandID(result.CommandID); err != nil || scope.CommandID != result.CommandID ||
			scope.TenantID != fixture.TenantID || scope.UserID != fixture.UserID || scope.ActorID != fixture.UserID || scope.ActorKind != "user" ||
			scope.OperationID != "identity.organization.team."+fixture.Operation || scope.RecordID != fixture.OrganizationID ||
			scope.PolicyID == "" || scope.PolicyVersion == 0 || scope.SchemaID == "" || scope.SchemaVersion == 0 || scope.CorrelationID == "" {
			t.Fatal("team mutation substituted original actor, operation, organization or native recovery metadata")
		}
		return result
	}
	original, repeated := perform(), perform()
	if !reflect.DeepEqual(original, repeated) {
		t.Fatal("explicit team mutation retry did not retain the complete original native receipt")
	}
	t.Log("identitytest original-bearer team mutation verified")
}
