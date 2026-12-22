//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type referenceCutoverGraph struct {
	client       *http.Client
	base, origin string
}

// startReferenceCredentialsCutoverGraph composes one more initialized browser
// credentials graph whose native selection also enables immediate cutover.
// Its migrations are already applied by the protocol test's first graph.
func startReferenceCredentialsCutoverGraph(t *testing.T, ctx context.Context, config reference.ReferenceConfig, deps reference.ReferenceDependencies,
	workers []deliverypg.WorkerConfig, selected reference.StoreConfiguration, compose func(reference.StoreConfiguration, identityhttp.Origin) (reference.StoreSet, error),
) referenceCutoverGraph {
	t.Helper()
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	origin := identityhttp.Origin("https://" + api.Listener.Addr().String())
	native := *selected.SSOProviderCredentials
	native.EnabledCutover = true
	selected.SSOProviderCredentials = &native
	selected.HTTPSSOProviderCredentials = &reference.HTTPSSOProviderCredentialsConfiguration{Origins: []identityhttp.Origin{origin},
		AdminNamespace: "ref-credentials-cutover", AdminKey: [32]byte{0xe9}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("enabled cutover unexpectedly exhausted administrative admission")
			return ctx.Err()
		}}
	stores, err := compose(selected, origin)
	if err != nil {
		t.Fatal("compose the enabled-cutover credentials graph", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workerSet, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workerSet)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("enabled-cutover credentials graph is not ready", ready.Failures)
	}
	api.Config.Handler = server.Handler()
	api.StartTLS()
	client := api.Client()
	client.Timeout, client.Jar = 5*time.Second, nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return referenceCutoverGraph{client: client, base: api.URL, origin: string(origin)}
}

// referenceCredentialsCutover holds one protocol's rotated, still-disabled
// provider at version, generation and the hooks to enable it and seal bodies.
type referenceCredentialsCutover struct {
	provider            string
	version, generation uint64
	ordinary, cutover   referenceCutoverGraph
	state               func() referenceSSOProviderCredentialsSnapshot
	body                func(version, generation uint64) []byte
	enable              func(organization.DomainProof)
}

// proveReferenceCredentialsCutoverHTTPS proves enabled immediate cutover
// through the selected browser route: refused for a disabled provider and on
// the ordinary route, refused in disabled mode once enabled, then one exact
// enabled successor with retry recovery and a stale-key conflict.
func proveReferenceCredentialsCutoverHTTPS(t *testing.T, ctx context.Context, f liveStores, domain organization.DomainProof, cookies []*http.Cookie, csrf string, x referenceCredentialsCutover) {
	t.Helper()
	post := func(target referenceCutoverGraph, body []byte, key string) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.base+"/v1/sso/provider/credentials-rotate", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Origin", target.origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("X-CSRF-Token", csrf)
		response, err := target.client.Do(request)
		if err != nil {
			t.Fatal("enabled cutover HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || response.TLS == nil || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("enabled cutover response lost bounded TLS custody or issued a browser credential")
		}
		return response.StatusCode, data
	}
	enabledMode := func(version, generation uint64) []byte {
		t.Helper()
		body := bytes.Replace(x.body(version, generation), []byte(`{"mode":"none"}`), []byte(`{"mode":"enabled-immediate"}`), 1)
		if !bytes.Contains(body, []byte("enabled-immediate")) {
			t.Fatal("fixture did not select the enabled overlap mode")
		}
		return body
	}
	disabled := x.state()
	if status, _ := post(x.cutover, enabledMode(x.version, x.generation+1), "reference-cutover-disabled-provider"); status != http.StatusBadRequest || !reflect.DeepEqual(x.state(), disabled) {
		t.Fatal("enabled cutover replaced a disabled provider's credential", status)
	}
	x.enable(domain)
	active := x.state()
	if !active.enabled || active.version != strconv.FormatUint(x.version+1, 10) {
		t.Fatal("protocol provider was not enabled from its rotated credential", active)
	}
	if status, _ := post(x.ordinary, enabledMode(x.version+1, x.generation+1), "reference-cutover-ordinary"); status != http.StatusBadRequest || !reflect.DeepEqual(x.state(), active) {
		t.Fatal("ordinary credentials route accepted enabled cutover", status)
	}
	if status, _ := post(x.cutover, x.body(x.version+1, x.generation+1), "reference-cutover-disabled-mode"); status != http.StatusBadRequest || !reflect.DeepEqual(x.state(), active) {
		t.Fatal("disabled-only rotation replaced an enabled provider's credential", status)
	}
	body, key := enabledMode(x.version+1, x.generation+1), "reference-cutover-original"
	status, first := post(x.cutover, body, key)
	var reply struct {
		ProviderID string `json:"providerID"`
		Version    uint64 `json:"version"`
		Active     bool   `json:"active"`
	}
	if status != http.StatusOK || json.Unmarshal(first, &reply) != nil || reply.ProviderID != x.provider || reply.Version != x.version+2 || !reply.Active {
		t.Fatal("selected route did not commit the enabled successor", status, string(first))
	}
	successor := x.state()
	if !successor.enabled || successor.version != strconv.FormatUint(x.version+2, 10) || successor.generation != strconv.FormatUint(x.generation+1, 10) ||
		successor.commands != active.commands+1 || successor.effects != active.effects+1 || successor.audits != active.audits+1 || successor.events != active.events+1 {
		t.Fatal("enabled cutover did not commit exactly one enabled successor and effect set", successor)
	}
	var enabledGeneration string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT enablement_credential_generation::text FROM sso_providers.providers WHERE provider_id=$1`, x.provider).Scan(&enabledGeneration); err != nil ||
		enabledGeneration != strconv.FormatUint(x.generation+1, 10) {
		t.Fatal("enabled installation still admits the predecessor generation", enabledGeneration, err)
	}
	if status, retry := post(x.cutover, body, key); status != http.StatusOK || !bytes.Equal(retry, first) || !reflect.DeepEqual(x.state(), successor) {
		t.Fatal("exact cutover retry changed the successor or response", status)
	}
	if status, _ := post(x.cutover, body, "reference-cutover-stale"); status != http.StatusConflict || !reflect.DeepEqual(x.state(), successor) {
		t.Fatal("stale enabled cutover crossed the current-provider fence", status)
	}
}

// prepareReferenceCutoverDomain proves the provider's domain while the
// organization is still at its first version. Cutover needs no domain storage;
// the fixture installs that history only to enable the provider from real proof.
func prepareReferenceCutoverDomain(t *testing.T, ctx context.Context, f liveStores, owner *referenceEnforcementAdminFixture, bearer auth.BearerCredential,
	actor identity.UserID, org organization.ID, domain string,
) organization.DomainProof {
	t.Helper()
	claims, err := (organizationpg.DomainClaimMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := (organizationpg.DomainEvidenceMigrationSource{Version: 2}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range append(claims, evidence...) {
		if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install the fixture's organization domain history", err)
		}
	}
	owner.organization = org
	owner.activation = &referenceEnforcementActivationFixture{domain: domain}
	return owner.enforcementDomainProof(t, ctx, f, bearer, referenceEnforcementProvisionPolicy{owner: actor, org: org})
}
