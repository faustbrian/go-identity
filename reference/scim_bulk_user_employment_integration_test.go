//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMBulkUserEmploymentHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimBulk: true,
		scimBulkUserEmployment: &referenceSCIMBulkUserEmploymentWitness{},
	})
}

type referenceSCIMBulkUserEmploymentWitness struct{}

func (*referenceSCIMBulkUserEmploymentWitness) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, serverConfig reference.ReferenceConfig, workers []deliverypg.WorkerConfig, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	var err error
	source.native, err = scimpg.NewService(f.pool, source.config, source.keys)
	if err != nil {
		t.Fatal("construct ordinary native User owner at the selected origin", err)
	}
	createReferenceSCIMOrganization(t, ctx, features, cookies, csrf, source)
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: authorization.TenantID(source.config.Scope.TenantID), PolicyNamespace: source.config.AuthorityNamespace,
		SubjectID: authorization.SubjectID(source.config.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize existing SCIM service principal", err)
	}
	if _, err := f.stores.InitializeSCIMBulkConnection(ctx); err != nil {
		t.Fatal("initialize selected configured SCIM connection", err)
	}
	conflicting := c
	cores := *c.SCIMBulk
	cores.UserAddresses, cores.UserEmployment = true, true
	conflicting.SCIMBulk = &cores
	if stores, err := reference.ComposeStores(conflicting, deps); err == nil {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = stores.Close(bounded)
		t.Fatal("conflicting startup core selections were silently combined")
	}
	composeClient := func(profile scim.BulkUserCoreProfile) *http.Client {
		t.Helper()
		selected := c
		bulk := *c.SCIMBulk
		bulk.UserAddresses = profile == scim.BulkUserAddressesV1
		bulk.UserEmployment = profile == scim.BulkUserEmploymentV1
		selected.SCIMBulk = &bulk
		stores, err := reference.ComposeStores(selected, deps)
		if err != nil {
			t.Fatal("recompose exact SCIM Bulk selection", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err := stores.Close(bounded); err != nil {
				t.Error("close owned SCIM graph", err)
			}
		})
		providers, err := reference.ComposeProviders(stores)
		if err != nil {
			t.Fatal(err)
		}
		selectedWorkers, err := reference.ComposeWorkers(stores, providers, workers...)
		if err != nil {
			t.Fatal(err)
		}
		selectedFeatures, err := reference.ComposeFeatures(stores, providers, selectedWorkers)
		if err != nil {
			t.Fatal(err)
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize reconstructed SCIM graph", err)
		}
		server, err := reference.NewServer(serverConfig, deps, selectedFeatures)
		if err != nil {
			t.Fatal(err)
		}
		https := httptest.NewTLSServer(server.Handler())
		t.Cleanup(https.Close)
		transport := https.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, https.Listener.Addr().String())
		}
		out := &http.Client{Transport: transport, Timeout: 10 * time.Second}
		t.Cleanup(out.CloseIdleConnections)
		return out
	}
	call := func(selected *http.Client, body, key, bearer string, status int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/scim/v2/Bulk", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/scim+json")
		request.Header.Set("Authorization", "Bearer "+bearer)
		request.Header.Set("Idempotency-Key", key)
		response, err := selected.Do(request)
		if err != nil {
			t.Fatal("SCIM employment HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatal("SCIM employment response or bounded cleanup", response.StatusCode, status)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" || bytes.Contains(wire, []byte(source.bearer.Token())) {
			t.Fatal("SCIM employment response lost transport or credential isolation")
		}
		return wire
	}
	child := func(wire []byte, code, kind string) (string, scim.Version) {
		t.Helper()
		var result struct {
			Operations []struct {
				Status, Location string
				Version          scim.Version
				Response         struct {
					SCIMType string `json:"scimType"`
				}
			}
		}
		if json.Unmarshal(wire, &result) != nil || len(result.Operations) != 1 || result.Operations[0].Status != code || result.Operations[0].Response.SCIMType != kind {
			t.Fatal("employment Bulk lost its ordered child result", code, kind)
		}
		return strings.TrimPrefix(result.Operations[0].Location, source.config.BaseURL+"/Users/"), result.Operations[0].Version
	}
	body := func(operation map[string]any) string {
		t.Helper()
		wire, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"}, "Operations": []any{operation}})
		if err != nil {
			t.Fatal(err)
		}
		return string(wire)
	}
	seed, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserCreate, Credential: source.bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"RetainedEmploymentHTTP"}`)})
	if err != nil || seed.Status != 201 {
		t.Fatal("seed ordinary native target", err)
	}
	var target struct{ ID string }
	if json.Unmarshal(seed.Body, &target) != nil || target.ID == "" {
		t.Fatal("ordinary native seed identity")
	}
	retainedRequest := body(map[string]any{"method": "PATCH", "path": "/Users/" + target.ID, "version": seed.ETag,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"title","value":"Must remain denied"}]}`)})
	addresses := composeClient(scim.BulkUserAddressesV1)
	retained := call(addresses, retainedRequest, "employment-retained-schema4", source.bearer.Token(), 200)
	child(retained, "400", "invalidPath")
	if replay := call(client, retainedRequest, "employment-retained-schema4", source.bearer.Token(), 200); !bytes.Equal(replay, retained) {
		t.Fatal("employment startup reinterpreted retained Schema4 denial")
	}
	freshRequest := body(map[string]any{"method": "POST", "path": "/Users", "bulkId": "employment-create",
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"FreshEmploymentHTTP","title":"Engineer","userType":"Employee","addresses":[{"country":"FI"}]}`)})
	call(client, freshRequest, "employment-foreign-credential", "unknown-employment-bearer", 401)
	// Startup selection is copied, not read from a caller-owned mutable flag.
	c.SCIMBulk.UserEmployment = false
	fresh := call(client, freshRequest, "employment-fresh-schema5", source.bearer.Token(), 200)
	id, version := child(fresh, "201", "")
	read := func() scim.Response {
		t.Helper()
		out, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserGet, Credential: source.bearer, ResourceID: id})
		if err != nil || out.ETag != version || !bytes.Contains(out.Body, []byte(`"title":"Engineer"`)) || !bytes.Contains(out.Body, []byte(`"userType":"Employee"`)) {
			t.Fatal("HTTPS result did not commit ordinary native employment data", err)
		}
		return out
	}
	before := read()
	deniedRequest := body(map[string]any{"method": "PATCH", "path": "/Users/" + id, "version": version,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Must roll back"},{"op":"replace","path":"userType","value":false}]}`)})
	child(call(client, deniedRequest, "employment-invalid-type", source.bearer.Token(), 200), "400", "invalidValue")
	if after := read(); !bytes.Equal(after.Body, before.Body) {
		t.Fatal("denied HTTP employment child committed a preceding change")
	}
	restarted := composeClient(scim.BulkUserEmploymentV1)
	if replay := call(restarted, freshRequest, "employment-fresh-schema5", source.bearer.Token(), 200); !bytes.Equal(replay, fresh) {
		t.Fatal("selected restart changed original terminal response")
	}
	call(addresses, freshRequest, "employment-fresh-schema5", source.bearer.Token(), 503)
	if after := read(); !bytes.Equal(after.Body, before.Body) {
		t.Fatal("replay duplicated employment mutation effects")
	}
}
