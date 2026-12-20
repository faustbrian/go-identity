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

func TestReferencePostgresSCIMBulkUserAddressesHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimBulk: true,
		scimBulkUserAddresses: &referenceSCIMBulkUserAddressesWitness{},
	})
}

type referenceSCIMBulkUserAddressesWitness struct{}

func (*referenceSCIMBulkUserAddressesWitness) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, serverConfig reference.ReferenceConfig, workers []deliverypg.WorkerConfig, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	// The shared source builder sets its final service origin after constructing
	// its initial pure native helper. Bind reads/seeding to that same final config.
	var err error
	source.native, err = scimpg.NewService(f.pool, source.config, source.keys)
	if err != nil {
		t.Fatal("construct native owner with the selected service origin", err)
	}
	createReferenceSCIMOrganization(t, ctx, features, cookies, csrf, source)
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: authorization.TenantID(source.config.Scope.TenantID), PolicyNamespace: source.config.AuthorityNamespace,
		SubjectID: authorization.SubjectID(source.config.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize native configured SCIM principal", err)
	}
	if _, err := f.stores.InitializeSCIMBulkConnection(ctx); err != nil {
		t.Fatal("initialize selected configured SCIM connection", err)
	}
	// The default and restarted selection use exactly the same durable owners,
	// workers and network policy; only the trusted startup flag changes.
	composeClient := func(addresses bool) *http.Client {
		t.Helper()
		selected := c
		bulk := *c.SCIMBulk
		bulk.UserAddresses = addresses
		selected.SCIMBulk = &bulk
		stores, err := reference.ComposeStores(selected, deps)
		if err != nil {
			t.Fatal("recompose exact SCIM startup selection", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err := stores.Close(bounded); err != nil {
				t.Error("close owned SCIM startup graph", err)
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
			t.Fatal("initialize recomposed SCIM graph", err)
		}
		server, err := reference.NewServer(serverConfig, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose unchanged SCIM HTTPS routes", err)
		}
		https := httptest.NewTLSServer(server.Handler())
		t.Cleanup(https.Close)
		// Preserve the genuine configured origin/Host; only this client's TCP
		// destination changes to the separately selected loopback test router.
		transport := https.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, https.Listener.Addr().String())
		}
		out := &http.Client{Transport: transport, Timeout: 10 * time.Second}
		t.Cleanup(out.CloseIdleConnections)
		return out
	}
	call := func(selected *http.Client, body, key, bearer string, status int, mutate ...func(*http.Request)) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/scim/v2/Bulk", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/scim+json")
		request.Header.Set("Authorization", "Bearer "+bearer)
		request.Header.Set("Idempotency-Key", key)
		for _, change := range mutate {
			change(request)
		}
		response, err := selected.Do(request)
		if err != nil {
			t.Fatal("SCIM address HTTPS request failed", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatal("SCIM address response status or bounded cleanup", response.StatusCode, status)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" || bytes.Contains(wire, []byte(source.bearer.Token())) {
			t.Fatal("SCIM address response lost HTTPS, protocol or credential isolation")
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
		if json.Unmarshal(wire, &result) != nil || len(result.Operations) != 1 {
			t.Fatal("SCIM address response lost its one ordered child")
		}
		if result.Operations[0].Status != code || result.Operations[0].Response.SCIMType != kind {
			t.Fatal("SCIM address child result changed", result.Operations[0].Status, result.Operations[0].Response.SCIMType, "want", code, kind)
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
	// Seed through the ordinary native owner, not SQL or synthetic custody.
	seed, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserCreate, Credential: source.bearer,
		ContentType: "application/scim+json", IdempotencyKey: "reference-address-ordinary-seed",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"LegacyHTTPAddressTarget","displayName":"Unchanged"}`)})
	if err != nil || seed.Status != 201 {
		t.Fatal("seed ordinary native target under existing configured authority", err)
	}
	var target struct{ ID string }
	if json.Unmarshal(seed.Body, &target) != nil || target.ID == "" {
		t.Fatal("ordinary native seed lost its identity")
	}
	legacyRequest := body(map[string]any{"method": "PATCH", "path": "/Users/" + target.ID, "version": seed.ETag,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"addresses","value":[{"country":"FI"}]}]}`)})
	defaultClient := composeClient(false)
	legacy := call(defaultClient, legacyRequest, "reference-legacy-address-request", source.bearer.Token(), 200)
	child(legacy, "400", "invalidPath")
	if replay := call(client, legacyRequest, "reference-legacy-address-request", source.bearer.Token(), 200); !bytes.Equal(replay, legacy) {
		t.Fatal("selected startup reinterpreted retained Schema3 HTTP denial")
	}
	freshRequest := body(map[string]any{"method": "POST", "path": "/Users", "bulkId": "fresh-address",
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"FreshHTTPAddress","displayName":"Fresh address","addresses":[{"type":"work","locality":"Helsinki","country":"FI"}]}`)})
	call(client, freshRequest, "reference-address-bearer-denial", "unknown-scim-address-bearer", 401)
	call(client, freshRequest, "reference-address-host-denial", source.bearer.Token(), 403, func(r *http.Request) { r.Host = "localhost" })
	// Mutating caller configuration after composition cannot downgrade the
	// selected executor or reinterpret its original preparation.
	c.SCIMBulk.UserAddresses = false
	fresh := call(client, freshRequest, "reference-fresh-address-request", source.bearer.Token(), 200)
	id, version := child(fresh, "201", "")
	read := func() scim.Response {
		t.Helper()
		out, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserGet, Credential: source.bearer, ResourceID: id})
		if err != nil || out.ETag != version || !bytes.Contains(out.Body, []byte(`"locality":"Helsinki"`)) {
			t.Fatal("HTTPS result did not commit the native address representation", err)
		}
		return out
	}
	before := read()
	denial := body(map[string]any{"method": "PATCH", "path": "/Users/" + id, "version": version,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Must roll back"},{"op":"replace","path":"addresses[type eq \"work\"].country","value":"USA"}]}`)})
	child(call(client, denial, "reference-invalid-country-request", source.bearer.Token(), 200), "400", "invalidValue")
	if got := read(); !bytes.Equal(got.Body, before.Body) {
		t.Fatal("denied HTTP address child committed its preceding operation")
	}
	restarted := composeClient(true)
	if replay := call(restarted, freshRequest, "reference-fresh-address-request", source.bearer.Token(), 200); !bytes.Equal(replay, fresh) {
		t.Fatal("reconstructed selected HTTP graph changed terminal bytes")
	}
	call(defaultClient, freshRequest, "reference-fresh-address-request", source.bearer.Token(), 503)
	if replay := call(restarted, legacyRequest, "reference-legacy-address-request", source.bearer.Token(), 200); !bytes.Equal(replay, legacy) {
		t.Fatal("reconstructed selected HTTP graph changed historical invalidPath")
	}
	if got := read(); !bytes.Equal(got.Body, before.Body) {
		t.Fatal("HTTP exact replay duplicated an address mutation")
	}
}
