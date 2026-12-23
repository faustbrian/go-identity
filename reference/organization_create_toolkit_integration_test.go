//go:build integration

package reference_test

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

const referenceOrganizationCreateToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_ORGANIZATION_CREATE_BINARY"

// TestReferencePostgresOrganizationCreateToolkit runs the identitytest
// organization create, update, save and member add/remove helpers against a
// fresh Reference graph through the isolated child test binary.
func TestReferencePostgresOrganizationCreateToolkit(t *testing.T) {
	if os.Getenv(referenceOrganizationCreateToolkitBinaryEnv) == "" {
		t.Skip("no isolated organization create toolkit selected")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationCreateToolkit: true, postgresBaseline: true})
}

func proveReferenceOrganizationCreateToolkit(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	binary := os.Getenv(referenceOrganizationCreateToolkitBinaryEnv)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	member := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages)
	// Use the listener certificate this fixture's own client verified.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/organization/list?limit=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("verified Reference listener unavailable", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.VerifiedChains[0]) == 0 {
		t.Fatal("organization create consumer needs the verified native test server certificate")
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.VerifiedChains[0][0].Raw})
	fixture := struct {
		Origin, Certificate, OwnerBearer, OutsiderBearer, Owner, Tenant, Member string
		RemoveMember                                                            bool
	}{base, string(cert), owner.auth.Bearer.Token(), member.auth.Bearer.Token(), string(owner.user), string(owner.auth.TenantID), string(member.user), true}
	runExternalPasswordSessionConsumer(t, ctx, binary, "^TestReferenceOrganizationCreateLoopback$",
		"IDENTITYTEST_REFERENCE_ORGANIZATION_STDIN=1", "identitytest organization create and membership verified", fixture)
}
