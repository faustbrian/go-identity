//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
	password "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresOAuthWorkloadExchangeHTTPS(t *testing.T) {
	for _, populated := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh", true: "populated-v2"}[populated], func(t *testing.T) {
			proveReferenceOAuthWorkloadExchange(t, populated)
		})
	}
}

func proveReferenceOAuthWorkloadExchange(t *testing.T, populated bool) {
	const (
		standardGrant       = "urn:ietf:params:oauth:grant-type:token-exchange"
		standardAccessType  = "urn:ietf:params:oauth:token-type:access_token"
		privateSessionGrant = "urn:golib:params:oauth:grant-type:session-jwt"
	)

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newLiveStoresProfile(t, ctx, false, true)
	network := httptest.NewUnstartedServer(nil)
	t.Cleanup(network.Close)
	origin := "https://" + network.Listener.Addr().String()
	c, deps, policies, secret := referenceWorkloadConfiguration(t, f.config, origin)
	deps.PostgreSQL = f.pool
	foreign := c.OAuthWorkload.Protocol.Clients[0]
	foreign.ID = "reference-other-machine"
	credential, err := password.NewSecret([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier(foreign.ID, foreign.Version, credential)
	credential.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthWorkload.Protocol.Clients = append(c.OAuthWorkload.Protocol.Clients, foreign)
	c.OAuthWorkload.Protocol.ClientSecrets = append(c.OAuthWorkload.Protocol.ClientSecrets, verifier)
	config := referenceWorkloadServerConfig(policies)
	compose := func(selected reference.StoreConfiguration) (reference.StoreSet, reference.FeatureSet, *reference.Server) {
		t.Helper()
		stores, err := reference.ComposeStores(selected, deps)
		if err != nil {
			t.Fatal("configured workload stores", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err := stores.Close(bounded); err != nil {
				t.Error(err)
			}
		})
		providers, err := reference.ComposeProviders(stores)
		if err != nil {
			t.Fatal(err)
		}
		workers, err := reference.ComposeWorkers(stores, providers)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(stores, providers, workers)
		if err != nil {
			t.Fatal(err)
		}
		server, err := reference.NewServer(config, deps, features)
		if err != nil {
			t.Fatal("configured workload HTTPS server", err)
		}
		return stores, features, server
	}
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "oauth-server/postgres"}
	install := func(stores reference.StoreSet, forward bool) {
		t.Helper()
		request := applyRequest(t, ctx, stores, modules)
		if forward {
			if len(request.Plan.Steps) != 1 || request.Plan.Steps[0].Owner != "oauth-server/postgres" || request.Plan.Steps[0].FromVersion != 2 || request.Plan.Steps[0].ToVersion != 3 {
				t.Fatal("exchange activation did not preserve the populated native prefix")
			}
			request.CommandID = "migration_workload_exchange_0002"
			var err error
			request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("apply-workload-exchange-forward-key"))
			if err != nil {
				t.Fatal(err)
			}
		}
		if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
			t.Fatal("owned workload exchange migration", err)
		}
		if !forward {
			// Audit roles are cluster-wide, while this fixture owns one database.
			t.Cleanup(func() {
				bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
				defer stop()
				if _, err := f.pool.Raw().Exec(bounded, "DROP OWNED BY audit_writer,audit_reader,audit_retention; DROP ROLE audit_writer,audit_reader,audit_retention"); err != nil {
					t.Error("owned exchange audit role cleanup", err)
				}
			})
		}
	}
	advance := func(namespace, subject string) {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			_ = tx.Rollback(bounded)
		}()
		scope := authority.AuthorityScope{TenantID: authorization.TenantID(otpTenant), PolicyNamespace: namespace, SubjectID: authorization.SubjectID(subject)}
		if _, err := authority.AdvanceAuthority(ctx, tx, scope, 1, time.Second); err != nil {
			t.Fatal("advance fixture-owned authority", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var serving atomic.Pointer[reference.Server]
	network.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serving.Load().Handler().ServeHTTP(w, r) })
	network.Config.ReadHeaderTimeout = 2 * time.Second
	network.Config.ReadTimeout, network.Config.WriteTimeout = 5*time.Second, 5*time.Second
	network.StartTLS()
	client := network.Client()
	client.Timeout = 6 * time.Second
	call := func(clientID, action string, form url.Values, expected ...int) map[string]json.RawMessage {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/oauth2/"+action, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("actual HTTPS workload exchange", action, err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 16385))
		if len(expected) == 0 {
			expected = []int{http.StatusOK}
		}
		if err != nil || len(body) > 16384 || !slices.Contains(expected, res.StatusCode) {
			t.Fatal("workload exchange response", action, res.StatusCode)
		}
		if res.Header.Get("Cache-Control") != "no-store" || bytes.Contains(body, []byte(secret)) {
			t.Fatal("workload exchange response custody", action)
		}
		if action == "revoke" && res.StatusCode == http.StatusOK {
			if len(body) != 0 {
				t.Fatal("revocation disclosed a response body")
			}
			return nil
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal("workload exchange JSON", action)
		}
		if res.StatusCode != http.StatusOK {
			if len(out) != 1 || out["error"] == nil {
				t.Fatal("denial disclosed credentials or internal metadata")
			}
			for _, value := range form["subject_token"] {
				if bytes.Contains(body, []byte(value)) {
					t.Fatal("denial echoed source custody")
				}
			}
		}
		return out
	}
	issue := func(clientID string) string {
		t.Helper()
		out := call(clientID, "token", url.Values{"grant_type": {"client_credentials"}, "resource": {"https://resource.example"}, "scope": {"workload:read workload:write"}})
		var wire, kind string
		var expires int
		if len(out) != 4 || json.Unmarshal(out["access_token"], &wire) != nil || wire == "" || json.Unmarshal(out["token_type"], &kind) != nil || kind != "Bearer" || json.Unmarshal(out["expires_in"], &expires) != nil || expires < 1 || expires > 30 || string(out["scope"]) != `"workload:read workload:write"` {
			t.Fatal("client credentials lost bounded access-only semantics")
		}
		return wire
	}
	exchangeForm := func(source, scopes string) url.Values {
		return url.Values{"grant_type": {standardGrant}, "subject_token": {source}, "subject_token_type": {standardAccessType}, "requested_token_type": {standardAccessType}, "resource": {"https://resource.example"}, "scope": {scopes}}
	}
	introspect := func(clientID, token string) map[string]json.RawMessage {
		return call(clientID, "introspect", url.Values{"token": {token}, "token_type_hint": {"access_token"}})
	}
	counts := func() [3]int64 {
		t.Helper()
		var result [3]int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.artifacts),(SELECT count(*) FROM oauth_store.effects)`).Scan(&result[0], &result[1], &result[2]); err != nil {
			t.Fatal(err)
		}
		return result
	}
	var oldServer *reference.Server
	var oldToken, oldArtifact string
	if populated {
		stores, features, server := compose(c)
		oldServer = server
		install(stores, false)
		if err := stores.BootstrapOAuthWorkloads(ctx); err != nil {
			t.Fatal(err)
		}
		advance(c.OAuthWorkload.PolicyNamespace, "oauth-worker")
		if err := features.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		serving.Store(server)
		oldToken = issue("reference-machine")
		if out := introspect("reference-machine", oldToken); string(out["active"]) != "true" {
			t.Fatal("populated v2 root not usable before activation")
		}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('id',artifact_id,'grant',grant_id,'payload',payload,'state',state,'expires',expires_at,'parent',parent_artifact_id)::text FROM oauth_store.artifacts`).Scan(&oldArtifact); err != nil {
			t.Fatal(err)
		}
	}
	selected := c
	protocol := *c.OAuthWorkload
	protocol.Protocol.WorkloadExchange = &oauth.WorkloadExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Second}
	protocol.WorkloadExchangeClientNamespace = "oauth-exchange-clients"
	selected.OAuthWorkload = &protocol
	httpSelection := *c.HTTPOAuthWorkload
	httpSelection.WorkloadExchange = true
	selected.HTTPOAuthWorkload = &httpSelection
	stores, features, server := compose(selected)
	if populated {
		// Machine authority already exists; only the new migration is missing.
		if err := stores.BootstrapOAuthWorkloadExchangeClients(ctx); err == nil {
			t.Fatal("client bootstrap bypassed the pending exchange migration")
		}
		var premature int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$2`, otpTenant, protocol.WorkloadExchangeClientNamespace).Scan(&premature); err != nil || premature != 0 {
			t.Fatal("client bootstrap wrote authority before its migration", err)
		}
	}
	install(stores, populated)
	status, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"oauth-server/postgres"}})
	if err != nil || len(status.Statuses) != 1 || status.Statuses[0].CurrentVersion != 3 || status.Statuses[0].RequiredVersion != 3 || status.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("selected native v3 history not exact and compatible", err)
	}
	if populated {
		var retained string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('id',artifact_id,'grant',grant_id,'payload',payload,'state',state,'expires',expires_at,'parent',parent_artifact_id)::text FROM oauth_store.artifacts`).Scan(&retained); err != nil || retained != oldArtifact {
			t.Fatal("v3 migration changed the populated root", err)
		}
		if out := introspect("reference-machine", oldToken); string(out["active"]) != "true" {
			t.Fatal("optional v3 migration broke original v2-profile introspection")
		}
		var conflict identity.ConflictError
		if err := stores.BootstrapOAuthWorkloads(ctx); !errors.As(err, &conflict) {
			t.Fatal("activation reset existing machine authority", err)
		}
	} else if err := stores.BootstrapOAuthWorkloads(ctx); err != nil {
		t.Fatal(err)
	}
	serving.Store(server)
	if err := features.Initialize(ctx); err == nil || server.Readiness(ctx).Ready {
		t.Fatal("missing per-client epochs admitted selected exchange initialization")
	}
	before := counts()
	call("reference-machine", "token", exchangeForm(strings.Repeat("A", 43), "workload:read"), http.StatusServiceUnavailable)
	if counts() != before {
		t.Fatal("uninitialized exchange persisted a credential")
	}
	if err := stores.BootstrapOAuthWorkloadExchangeClients(ctx); err != nil {
		t.Fatal("explicit independent client epoch bootstrap", err)
	}
	var clientConflict identity.ConflictError
	if err := stores.BootstrapOAuthWorkloadExchangeClients(ctx); !errors.As(err, &clientConflict) {
		t.Fatal("repeated client bootstrap did not refuse established epochs", err)
	}
	var machineVersion uint64
	var exactClients int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version FROM public.authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$2 AND subject_id='oauth-worker'`, otpTenant, protocol.PolicyNamespace).Scan(&machineVersion); err != nil || machineVersion != map[bool]uint64{false: 1, true: 2}[populated] {
		t.Fatal("client bootstrap changed machine epoch", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$2 AND subject_id IN ('reference-machine','reference-other-machine') AND version=1`, otpTenant, protocol.WorkloadExchangeClientNamespace).Scan(&exactClients); err != nil || exactClients != 2 {
		t.Fatal("client bootstrap did not initialize exact registration epochs", err)
	}
	if err := features.Initialize(ctx); err != nil || !server.Readiness(ctx).Ready {
		t.Fatal("selected exchange graph not ready after explicit bootstrap", err)
	}
	selectedDocument := server.OpenAPI().JSON()
	for _, field := range []string{standardGrant, "subject_token", "subject_token_type", "issued_token_type"} {
		if !bytes.Contains(selectedDocument, []byte(field)) {
			t.Fatal("selected exchange omitted its public wire contract", field)
		}
	}
	if bytes.Contains(selectedDocument, []byte(privateSessionGrant)) {
		t.Fatal("standard exchange advertised the unselected private session grant")
	}
	if populated {
		before = counts()
		call("reference-machine", "token", exchangeForm(oldToken, "workload:read"), http.StatusBadRequest)
		if counts() != before {
			t.Fatal("exchange silently adopted a preactivation root")
		}
		serving.Store(oldServer)
		if out := introspect("reference-machine", oldToken); string(out["active"]) != "true" {
			t.Fatal("denied adoption changed the original root")
		}
		serving.Store(server)
	}
	root := issue("reference-machine")
	before = counts()
	if out := call("reference-machine", "token", url.Values{"grant_type": {privateSessionGrant}}, http.StatusBadRequest); string(out["error"]) != `"unsupported_grant_type"` {
		t.Fatal("private session grant was not rejected as a distinct unselected grant")
	}
	for _, tc := range []struct {
		name   string
		field  string
		values []string
	}{
		{"unsupported subject type", "subject_token_type", []string{"urn:ietf:params:oauth:token-type:id_token"}},
		{"unsupported requested type", "requested_token_type", []string{"urn:ietf:params:oauth:token-type:refresh_token"}},
		{"duplicate grant selector", "grant_type", []string{standardGrant, "client_credentials"}},
		{"conflicting target selectors", "audience", []string{"https://resource.example"}},
		{"unselected actor", "actor_token", []string{"unselected"}},
	} {
		form := exchangeForm(root, "workload:read")
		form[tc.field] = tc.values
		if out := call("reference-machine", "token", form, http.StatusBadRequest); string(out["error"]) != `"invalid_request"` {
			t.Fatal("invalid standard exchange did not return the closed request error", tc.name)
		}
	}
	unregistered := exchangeForm(root, "workload:read")
	unregistered.Set("resource", "https://unregistered.example")
	call("reference-machine", "token", unregistered, http.StatusBadRequest)
	if counts() != before {
		t.Fatal("denied exchange input created a grant, artifact or effect")
	}
	childResult := call("reference-machine", "token", exchangeForm(root, "workload:read"))
	var child string
	var expires int
	if len(childResult) != 5 || json.Unmarshal(childResult["access_token"], &child) != nil || child == "" || child == root || string(childResult["token_type"]) != `"Bearer"` || string(childResult["issued_token_type"]) != `"`+standardAccessType+`"` || string(childResult["scope"]) != `"workload:read"` || json.Unmarshal(childResult["expires_in"], &expires) != nil || expires < 1 || expires > 30 {
		t.Fatal("RFC8693 result lost narrowed access-only semantics")
	}
	active := introspect("reference-machine", child)
	if string(active["active"]) != "true" || string(active["client_id"]) != `"reference-machine"` || string(active["sub"]) != `"oauth-worker"` || string(active["scope"]) != `"workload:read"` || string(active["aud"]) != `"https://resource.example"` || string(active["iss"]) != `"`+origin+`"` {
		t.Fatal("exchanged token lost workload/client/resource binding")
	}
	var lineage int
	if err := f.pool.Raw().QueryRow(ctx, `
SELECT count(*)
FROM oauth_store.artifacts c
JOIN oauth_store.artifacts p ON p.artifact_id=c.parent_artifact_id
JOIN oauth_store.grants g ON g.grant_id=c.grant_id
WHERE c.workload_exchange AND NOT p.workload_exchange
 AND c.workload_only AND p.workload_only
 AND c.payload->'Exchange'->>'RootID'=p.artifact_id
 AND (c.payload->'Exchange'->>'RootVersion')::integer=p.metadata_version
 AND (c.payload->'Exchange'->>'ParentVersion')::integer=p.metadata_version
 AND (c.payload->'Exchange'->>'GrantVersion')::numeric=g.version
 AND c.payload->'Exchange'->>'ClientID'='reference-machine'
 AND c.payload->'Exchange'->>'WorkloadID'='oauth-worker'
 AND c.payload->'Exchange'->>'PlatformOwner'='deployment'
 AND (c.payload->'Exchange'->>'ClientAuthorizationVersion')::numeric=1
 AND c.expires_at<=p.expires_at AND c.expires_at<=c.created_at+interval '5 minutes'
 AND (c.payload->'Exchange'->>'SourceValidUntil')::timestamptz>(c.payload->'Exchange'->>'SourceReadStartedAt')::timestamptz
 AND (c.payload->'Exchange'->>'SourceValidUntil')::timestamptz<=(c.payload->'Exchange'->>'SourceReadStartedAt')::timestamptz+interval '20 seconds'`).Scan(&lineage); err != nil || lineage != 1 {
		t.Fatal("native lineage did not preserve actual parent, root and freshness ceiling", err)
	}
	if binary := os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_WORKLOAD_EXCHANGE_BINARY"); binary != "" {
		if network.Certificate() == nil || network.URL != origin || !referenceAdminInventoryLoopbackOrigin(origin) {
			t.Fatal("invalid isolated workload exchange consumer endpoint")
		}
		certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: network.Certificate().Raw})
		// The child borrows real configured client/source custody only through
		// the shared private stdin bridge; it returns no issued token to us.
		runExternalPasswordSessionConsumer(t, ctx, binary, "^TestReferenceOAuthWorkloadExchangeLoopback$",
			"IDENTITYTEST_REFERENCE_OAUTH_WORKLOAD_EXCHANGE_STDIN=1", "identitytest workload exchange verified", struct {
				Origin, Certificate, ClientID, ClientSecret, SubjectToken, Scope, Resource string
			}{origin, string(certificate), "reference-machine", secret, root, "workload:read", "https://resource.example"})
	}
	before = counts()
	call("reference-machine", "token", exchangeForm(child, "workload:write"), http.StatusBadRequest)
	call(foreign.ID, "token", exchangeForm(root, "workload:read"), http.StatusBadRequest)
	if counts() != before {
		t.Fatal("scope expansion or foreign client persisted success")
	}
	disabled := selected
	disabledHTTP := *selected.HTTPOAuthWorkload
	disabledHTTP.WorkloadExchange = false
	disabled.HTTPOAuthWorkload = &disabledHTTP
	_, disabledFeatures, disabledServer := compose(disabled)
	if err := disabledFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{standardGrant, privateSessionGrant, "subject_token", "issued_token_type"} {
		if bytes.Contains(disabledServer.OpenAPI().JSON(), []byte(field)) {
			t.Fatal("unselected HTTP exchange advertised the grant", field)
		}
	}
	serving.Store(disabledServer)
	if out := call("reference-machine", "token", exchangeForm(root, "workload:read"), http.StatusBadRequest); string(out["error"]) != `"unsupported_grant_type"` {
		t.Fatal("disabled standard exchange was not rejected as an unselected grant")
	}
	if counts() != before {
		t.Fatal("unselected HTTP exchange reached native success")
	}
	serving.Store(server)
	call("reference-machine", "revoke", url.Values{"token": {root}, "token_type_hint": {"access_token"}})
	if out := introspect("reference-machine", child); len(out) != 1 || string(out["active"]) != "false" {
		t.Fatal("parent revocation did not withdraw delegated access")
	}
	before = counts()
	call("reference-machine", "token", exchangeForm(child, "workload:read"), http.StatusBadRequest)
	if counts() != before {
		t.Fatal("revoked lineage created another credential")
	}
	current := issue("reference-machine")
	independent := issue(foreign.ID)
	advance(protocol.WorkloadExchangeClientNamespace, "reference-machine")
	if server.Readiness(ctx).Ready {
		t.Fatal("changed client epoch still matched immutable registration readiness")
	}
	if out := introspect("reference-machine", current); len(out) != 1 || string(out["active"]) != "false" {
		t.Fatal("changed client epoch retained old access")
	}
	before = counts()
	call("reference-machine", "token", exchangeForm(current, "workload:read"), http.StatusBadRequest, http.StatusServiceUnavailable)
	call("reference-machine", "token", url.Values{"grant_type": {"client_credentials"}}, http.StatusBadRequest, http.StatusServiceUnavailable)
	if counts() != before {
		t.Fatal("unchanged client registration adopted a changed epoch")
	}
	if out := introspect(foreign.ID, independent); string(out["active"]) != "true" {
		t.Fatal("one client epoch withdrew the shared workload or sibling client")
	}
	_, reopenedFeatures, reopened := compose(selected)
	if err := reopenedFeatures.Initialize(ctx); err == nil || reopened.Readiness(ctx).Ready {
		t.Fatal("changed client epoch initialized as its original registration")
	}
	for _, table := range []string{"session_store.sessions", "otp_store.challenges", "identity.delivery_intents"} {
		var present bool
		if err := f.pool.Raw().QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", table).Scan(&present); err != nil || present {
			t.Fatal("exchange installed an unrelated owner", table, err)
		}
	}
	for _, table := range []string{"identity.users", "oauth_store.consents"} {
		var count int
		if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
			t.Fatal("exchange manufactured human authority", table, err)
		}
	}
}
