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
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresUserAPIKeyCreationMetadataHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyCreationMetadata: true, postgresBaseline: true})
}

func proveReferenceAPIKeyCreationMetadata(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	_, ordinary := composeReferenceAPIKeyGraph(t, c, deps, workers)
	if err := ordinary.Initialize(ctx); err != nil {
		t.Fatal("original USER graph readiness", err)
	}
	caller := referenceAPIKeyBearer(t, ctx, ordinary, c, origin, user)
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
		Key       *struct {
			ID       apikey.KeyID       `json:"id"`
			Version  uint64             `json:"version"`
			Metadata *map[string]string `json:"metadata"`
		} `json:"key"`
	}
	call := func(api *httptest.Server, key string, body map[string]any, foreign bool) (int, reply) {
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
		r.Header.Set("Authorization", "Bearer "+caller.Bearer.Token())
		r.Header.Set("Idempotency-Key", key)
		if foreign {
			r.Host = "foreign.example.invalid"
		}
		response, err := api.Client().Do(r)
		if err != nil {
			t.Fatal("actual USER creation metadata HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		var out reply
		if readErr != nil || closeErr != nil || len(payload) > 131072 || json.Unmarshal(payload, &out) != nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(caller.Bearer.Token())) || bytes.Contains(payload, []byte(`"digest"`)) {
			t.Fatal("USER creation response custody")
		}
		return response.StatusCode, out
	}
	count := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.keys WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ordinaryAPI := newHTTPS(ordinary)
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	body := map[string]any{"name": "USER creation metadata", "permissions": []string{"invoice.read"}, "expiresAt": expires, "metadata": map[string]string{}}
	before := count()
	if status, out := call(ordinaryAPI, "user-metadata-default-denied", body, false); status != 400 || out.Committed || out.Secret != "" || count() != before {
		t.Fatal("default USER route admitted unselected metadata", status)
	}
	h := *c.HTTPAPIKey
	h.UserCreateMetadata = true
	c.HTTPAPIKey = &h
	stores, selected := composeReferenceAPIKeyGraph(t, c, deps, workers)
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal("selected USER metadata graph readiness", err)
	}
	api := newHTTPS(selected)
	owner, err := selected.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	for i, specimen := range []struct {
		name    string
		present bool
		fields  map[string]string
	}{
		{name: "omitted"},
		{name: "empty", present: true, fields: map[string]string{}},
		{name: "populated", present: true, fields: map[string]string{"label": "self automation", "cost_center": "engineering"}},
	} {
		t.Run(specimen.name, func(t *testing.T) {
			input := maps.Clone(body)
			if specimen.present {
				input["metadata"] = maps.Clone(specimen.fields)
			} else {
				delete(input, "metadata")
			}
			key := "user-metadata-" + specimen.name
			creationAPI := api
			if !specimen.present {
				creationAPI = ordinaryAPI
			}
			status, issued := call(creationAPI, key, input, false)
			if status != 200 || !issued.Committed || issued.Secret == "" || issued.Key == nil || issued.Key.ID == "" || issued.Key.Version != 1 || issued.Recovery.UserID != user || count() != before+i+1 {
				t.Fatal("original USER metadata creation failed", status)
			}
			if (issued.Key.Metadata != nil) != specimen.present || issued.Key.Metadata != nil && !maps.Equal(*issued.Key.Metadata, specimen.fields) {
				t.Fatal("creation response changed metadata presence or original values")
			}
			replayedStatus, replayed := call(api, key, input, false)
			if replayedStatus != 200 || !replayed.Committed || replayed.Secret != "" || replayed.CommandID != issued.CommandID || replayed.Key == nil || replayed.Key.ID != issued.Key.ID || replayed.Key.Version != 1 || count() != before+i+1 {
				t.Fatal("original USER retry changed command, record or reveal custody", replayedStatus)
			}
			if (replayed.Key.Metadata != nil) != specimen.present || replayed.Key.Metadata != nil && !maps.Equal(*replayed.Key.Metadata, specimen.fields) {
				t.Fatal("original USER retry changed metadata")
			}
			changed := maps.Clone(input)
			changed["metadata"] = map[string]string{"label": "changed original intent"}
			if status, out := call(api, key, changed, false); status != 409 || out.Committed || out.Secret != "" || out.Key != nil || count() != before+i+1 {
				t.Fatal("changed USER metadata reused original create intent", status)
			}
			if !specimen.present || len(specimen.fields) == 0 {
				changed = maps.Clone(input)
				if specimen.present {
					delete(changed, "metadata")
				} else {
					changed["metadata"] = map[string]string{}
				}
				if status, out := call(api, key, changed, false); status != 409 || out.Secret != "" || out.Committed || count() != before+i+1 {
					t.Fatal("omitted and explicit empty metadata collapsed into the same intent", status)
				}
			}
			stored, err := owner.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: issued.Key.ID})
			if err != nil || stored.Record.Version != 1 || stored.Record.Owner.Spec().Kind != apikey.OwnerUser || stored.Record.Owner.Spec().UserID != user || stored.Record.Owner.Spec().OrganizationID != "" || !maps.Equal(stored.Record.Metadata.Fields(), specimen.fields) {
				t.Fatal("persisted original metadata changed USER credential ownership", err)
			}
		})
	}
	if t.Failed() {
		return
	}
	for name, value := range map[string]any{"null": nil, "nested": map[string]any{"label": map[string]string{"nested": "value"}}} {
		invalid := maps.Clone(body)
		invalid["metadata"] = value
		if status, out := call(api, "user-metadata-invalid-"+name, invalid, false); status != 400 || out.Committed || out.Secret != "" || count() != before+3 {
			t.Fatal("malformed USER creation metadata reached effects", status)
		}
	}
	if status, out := call(api, "user-metadata-foreign", body, true); status != 421 || out.Committed || out.Secret != "" || count() != before+3 {
		t.Fatal("USER metadata selected a foreign tenant", status)
	}
	organization := maps.Clone(body)
	organization["organizationID"] = "unselected-organization"
	if status, out := call(api, "user-metadata-organization", organization, false); status != 400 || out.Committed || out.Secret != "" || count() != before+3 {
		t.Fatal("USER metadata selected organization issuance", status)
	}
	if status, out := call(ordinaryAPI, "user-metadata-default-still-denied", body, false); status != 400 || out.Committed || out.Secret != "" || count() != before+3 {
		t.Fatal("selected graph broadened the ordinary USER route", status)
	}
	invalid := c
	bad := h
	bad.Create = false
	invalid.HTTPAPIKey = &bad
	if accepted, err := reference.ComposeStores(invalid, deps); err == nil {
		_ = accepted.Close(ctx)
		t.Fatal("Reference metadata selected without USER creation")
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if status, out := call(api, "user-metadata-after-close", body, false); status == 200 || out.Secret != "" || count() != before+3 {
		t.Fatal("closed Reference graph retained USER metadata issuance", status)
	}
}
