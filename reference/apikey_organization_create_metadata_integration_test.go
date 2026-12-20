//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationAPIKeyCreationMetadataHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organizationKey: true, organizationKeyCreationMetadata: true, postgresBaseline: true})
}

func proveReferenceOrganizationKeyCreationMetadata(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, ordinary reference.FeatureSet, orgID organization.ID, creatorUser identity.UserID, creator, current apikey.Authentication) {
	t.Helper()
	newHTTPS := func(features reference.FeatureSet) *httptest.Server {
		t.Helper()
		server, err := reference.NewServer(serverConfig, deps, features)
		if err != nil {
			t.Fatal(err)
		}
		api := httptest.NewTLSServer(server.Handler())
		t.Cleanup(api.Close)
		api.Client().Timeout = 5 * time.Second
		return api
	}
	type reply struct {
		Committed bool                   `json:"committed"`
		Secret    string                 `json:"secret"`
		CommandID identity.CommandID     `json:"commandID"`
		Recovery  identity.RecoveryQuery `json:"recovery"`
		Key       struct {
			ID       apikey.KeyID      `json:"id"`
			Version  uint64            `json:"version"`
			Metadata map[string]string `json:"metadata"`
		} `json:"key"`
	}
	call := func(api *httptest.Server, key string, body map[string]any, actor apikey.Authentication, foreign bool) (int, reply) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/apikey/create", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+actor.Bearer.Token())
		r.Header.Set("Idempotency-Key", key)
		if foreign {
			r.Host = "foreign.example.invalid"
		}
		response, err := api.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		var out reply
		if readErr != nil || closeErr != nil || len(payload) > 131072 || json.Unmarshal(payload, &out) != nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(actor.Bearer.Token())) || bytes.Contains(payload, []byte(`"digest"`)) {
			t.Fatal("organization creation response custody")
		}
		return response.StatusCode, out
	}
	count := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.keys WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(orgID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	fields := map[string]string{"label": "organization automation", "cost_center": "engineering"}
	body := map[string]any{"organizationID": string(orgID), "name": "organization metadata at issuance", "permissions": []string{"invoice.read"}, "expiresAt": time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), "metadata": fields}
	before := count()
	if status, out := call(newHTTPS(ordinary), "org-metadata-unselected", body, creator, false); status != 400 || out.Committed || out.Secret != "" || count() != before {
		t.Fatal("unselected creation metadata acquired native authority", status)
	}
	h := *c.HTTPAPIKey
	h.Create = true
	h.Rotate = false
	h.Revoke = false
	h.Update = false
	h.Get = false
	h.List = false
	h.OrganizationCreateMetadata = true
	c.HTTPAPIKey = &h
	for _, withoutCreate := range []bool{false, true} {
		invalid := c
		selection := h
		if withoutCreate {
			selection.Create = false
		} else {
			selection.OrganizationOwned = false
		}
		invalid.HTTPAPIKey = &selection
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			_ = graph.Close(ctx)
			t.Fatal("creation metadata accepted without explicit organization create selection")
		}
	}
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workers)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	api := newHTTPS(features)
	for _, bad := range []any{nil, []string{}, map[string]any{"label": nil}, map[string]string{"invalid key": "value"}} {
		invalid := maps.Clone(body)
		invalid["metadata"] = bad
		if status, out := call(api, "org-metadata-invalid", invalid, creator, false); status != 400 || out.Committed || out.Secret != "" || count() != before {
			t.Fatal("invalid creation metadata reached effects", status)
		}
	}
	self := maps.Clone(body)
	delete(self, "organizationID")
	if status, out := call(api, "org-metadata-self", self, creator, false); status != 400 || out.Committed || out.Secret != "" || count() != before {
		t.Fatal("organization metadata widened USER HTTP issuance", status)
	}
	if status, out := call(api, "org-metadata-foreign", body, creator, true); status != 421 || out.Committed || out.Secret != "" || count() != before {
		t.Fatal("foreign tenant acquired creation metadata authority", status)
	}
	status, issued := call(api, "org-metadata-original", body, creator, false)
	if status != 200 || !issued.Committed || issued.Secret == "" || issued.Key.Version != 1 || !maps.Equal(issued.Key.Metadata, fields) || issued.Recovery.UserID != creatorUser || issued.Key.ID == "" || count() != before+1 {
		t.Fatal("original organization create did not atomically bind metadata", status)
	}
	if status, out := call(api, "org-metadata-original", body, creator, false); status != 200 || !out.Committed || out.Secret != "" || out.CommandID != issued.CommandID || out.Key.ID != issued.Key.ID || !maps.Equal(out.Key.Metadata, fields) || count() != before+1 {
		t.Fatal("creation retry changed original metadata or reveal custody", status)
	}
	changed := maps.Clone(body)
	changed["metadata"] = map[string]string{"label": "changed intent"}
	if status, out := call(api, "org-metadata-original", changed, creator, false); status != 409 || out.Committed || out.Secret != "" || count() != before+1 {
		t.Fatal("changed metadata reused original create command", status)
	}
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	stored, err := keys.Get(ctx, apikey.GetRequest{Authentication: current, OrganizationID: apikey.OrganizationID(orgID), KeyID: issued.Key.ID})
	if err != nil || stored.Record.Metadata.Fields()["label"] != fields["label"] || stored.Record.Owner.Spec().OrganizationID != apikey.OrganizationID(orgID) || stored.Record.Owner.Spec().UserID != "" || stored.Record.Version != 1 {
		t.Fatal("persisted original organization metadata/owner differs", err)
	}
	orgs, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	removed, err := orgs.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: organization.Authentication{TenantID: current.TenantID, Bearer: current.Bearer}, OrganizationID: orgID, UserID: issued.Recovery.UserID, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "creation-metadata-remove-creator"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine metadata creator removal", err)
	}
	if status, out := call(api, "org-metadata-original", body, creator, false); status != 403 || out.Committed || out.Secret != "" || count() != before+1 {
		t.Fatal("removed creator retained original metadata creation authority", status)
	}
	secret, err := apikey.ParseSecret(issued.Secret)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := keys.VerifyAndConsume(ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: c.APIKey.Configuration.Spec().ID, ConfigurationRevision: c.APIKey.Configuration.Spec().Revision, Secret: secret, RequiredPermissions: []string{"invoice.read"}})
	if err != nil || verified.Result == nil || verified.Result.Owner.Spec().OrganizationID != apikey.OrganizationID(orgID) || verified.Result.Owner.Spec().UserID != "" {
		t.Fatal("creator removal changed independent organization credential ownership", err)
	}
	if status, out := call(api, "org-metadata-current-owner", body, current, false); status != 200 || !out.Committed || out.Secret == "" || out.Recovery.UserID == issued.Recovery.UserID || !maps.Equal(out.Key.Metadata, fields) || count() != before+2 {
		t.Fatal("current independent organization owner cannot create metadata key", status)
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := keys.CreateOrganization(ctx, apikey.OrganizationCreateRequest{}); err == nil || out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed {
		t.Fatal("closed metadata graph retained native issuance")
	}
}
