//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePostgresAPIKeyRetireRetainedRevision drives a full retire
// through the Reference graph: retire and evidence purge refuse without their
// selections, both refuse as not ready before their schema, readiness names a
// missing evidence index, and retire refuses before the cutoff and while a
// retained key's effect remains. Revoking the retained key (retire accepts
// any non-active status, revision_retire.go retiredRecord), aging only its
// effects and purging them lets retire finish. The purge keeps a younger
// effect, and an exact HTTPS retry of a purged create is a final 410.
func TestReferencePostgresAPIKeyRetireRetainedRevision(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyRetainedRetire: true, postgresBaseline: true})
}

func proveReferenceAPIKeyRetainedRetire(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	secretConfig := *c.HTTPAPIKey
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	_, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	epoch := func() uint64 {
		t.Helper()
		var wire string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, otpTenant, c.APIKey.Configuration.Spec().ID).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		n, err := strconv.ParseUint(wire, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	refusedAs := func(err error, field string) bool {
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		return ok && invalid.Field == field
	}
	if _, err := features.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); !refusedAs(err, "reference_api_key_retained_revision") {
		t.Fatal("retire ran without a retained selection", err)
	}
	if _, err := features.PurgeAPIKeyCommandEvidence(ctx, apikeypg.MinimumRetryHorizon, 8); !refusedAs(err, "reference_api_key_command_evidence") {
		t.Fatal("evidence purge ran without its selection", err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	key, _ := identity.NewIdempotencyKey([]byte("reference-retire-retained"))
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: "retire retained", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("Reference key issuance before adoption", err)
	}
	retainedKey, ok := issued.Record()
	if !ok {
		t.Fatal("the retained key record is absent")
	}
	until := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
	c = referenceRetainedSelection(t, c, until)
	c.APIKey.CommandEvidenceRetention = true
	c.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{Create: true, SecretNamespace: secretConfig.SecretNamespace, SecretKey: secretConfig.SecretKey}
	stores, selected := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if _, err := selected.PurgeAPIKeyCommandEvidence(ctx, apikeypg.MinimumRetryHorizon, 8); !errors.Is(err, apikeypg.ErrSchemaNotReady) {
		t.Fatal("evidence purge ran before its history", err)
	}
	installReferenceAPIKeyCommandEvidenceHistory(t, ctx, f, stores)
	adoptReferenceRetained(t, ctx, f, stores, selected, c, "retire")
	if _, err := selected.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); !errors.Is(err, apikeypg.ErrSchemaNotReady) {
		t.Fatal("retire ran without the command-effects key index", err)
	}
	steps, err := (apikeypg.UserAnonymizationMigrationSource{Version: 1, IndexVersion: 2}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, steps[1].UpSQL()); err != nil {
		t.Fatal("command-effects key index", err)
	}
	var conflict identity.ConflictError
	if _, err := selected.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); !errors.As(err, &conflict) {
		t.Fatal("retire ran before the cutoff", err)
	}
	server, err := reference.NewServer(serverConfig, deps, selected)
	if err != nil {
		t.Fatal(err)
	}
	proveReferenceAPIKeyCommandEvidenceReadiness(t, ctx, f, server)
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	api.Client().Timeout = 5 * time.Second
	type reply struct {
		Committed bool   `json:"committed"`
		Secret    string `json:"secret"`
		Error     string `json:"error"`
		Key       struct {
			ID apikey.KeyID `json:"id"`
		} `json:"key"`
	}
	input, err := json.Marshal(map[string]any{"name": "purge", "permissions": []string{"invoice.read"}, "expiresAt": time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)})
	if err != nil {
		t.Fatal(err)
	}
	create := func(requestKey string) (int, reply) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/apikey/create", bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", requestKey)
		r.Header.Set("Authorization", "Bearer "+caller.Bearer.Token())
		response, err := api.Client().Do(r)
		if err != nil {
			t.Fatal("API-key create HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		var out reply
		if readErr != nil || closeErr != nil || len(payload) > 131072 || json.Unmarshal(payload, &out) != nil || response.Header.Get("Cache-Control") != "no-store" || bytes.Contains(payload, []byte(caller.Bearer.Token())) {
			t.Fatal("API-key create response custody")
		}
		return response.StatusCode, out
	}
	status, aged := create("reference-purge-aged")
	if status != http.StatusOK || !aged.Committed || aged.Key.ID == "" {
		t.Fatal("HTTPS create of the aged key", status, aged.Error)
	}
	status, young := create("reference-purge-young")
	if status != http.StatusOK || !young.Committed || young.Key.ID == "" {
		t.Fatal("HTTPS create of the younger key", status, young.Error)
	}
	keys, err := selected.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	revocation, _ := identity.NewIdempotencyKey([]byte("reference-retire-revoke-retained"))
	if out, err := keys.Revoke(ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: revocation, KeyID: retainedKey.ID, ExpectedVersion: retainedKey.Version, Network: "127.0.0.1"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("revocation of the retained key", err)
	}
	time.Sleep(time.Until(until) + 50*time.Millisecond)
	if _, err := selected.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); !errors.As(err, &conflict) {
		t.Fatal("retire ran while the retained key's effects remained", err)
	}
	var rows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1`, otpTenant).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("a refused retire changed the retained row", rows, err)
	}
	// Age only the effects meant to purge: the retained key's create and
	// revoke and the aged key's create. The younger key's effect stays one
	// hour inside the horizon.
	purgeable, err := f.pool.Raw().Exec(ctx, `UPDATE identity_api_keys.command_effects SET committed_at=now()-interval '25 hours'
 WHERE tenant_id=$1 AND key_id=ANY($2::text[])`, otpTenant, []string{string(retainedKey.ID), string(aged.Key.ID)})
	if err != nil || purgeable.RowsAffected() < 3 {
		t.Fatal("age the purgeable effects", purgeable.RowsAffected(), err)
	}
	inside, err := f.pool.Raw().Exec(ctx, `UPDATE identity_api_keys.command_effects SET committed_at=now()-interval '23 hours'
 WHERE tenant_id=$1 AND key_id=$2`, otpTenant, string(young.Key.ID))
	if err != nil || inside.RowsAffected() != 1 {
		t.Fatal("age the younger effect inside the horizon", inside.RowsAffected(), err)
	}
	var purged int64
	for range 8 {
		n, err := selected.PurgeAPIKeyCommandEvidence(ctx, apikeypg.MinimumRetryHorizon, 2)
		if err != nil {
			t.Fatal("evidence purge", err)
		}
		purged += n
		if n < 2 {
			break
		}
	}
	var surviving int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$2`, otpTenant, string(young.Key.ID)).Scan(&surviving); err != nil || purged != purgeable.RowsAffected() || surviving != 1 {
		t.Fatal("the purge did not remove exactly the effects past the horizon", purged, purgeable.RowsAffected(), surviving, err)
	}
	if status, retried := create("reference-purge-aged"); status != http.StatusGone || retried.Error != "retry_horizon_expired" || retried.Committed || retried.Secret != "" || retried.Key.ID != "" {
		t.Fatal("an exact retry of a purged create was not a final 410", status, retried.Error)
	}
	if status, retried := create("reference-purge-young"); status != http.StatusOK || !retried.Committed || retried.Key.ID != young.Key.ID {
		t.Fatal("an exact retry inside the horizon lost its original result", status, retried.Error)
	}
	done := false
	for range 8 {
		if done, err = selected.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); err != nil {
			t.Fatal("retire after the purge", err)
		}
		if done {
			break
		}
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1`, otpTenant).Scan(&rows); err != nil || !done || rows != 0 {
		t.Fatal("retire did not remove the retained row", done, rows, err)
	}
}

// installReferenceAPIKeyCommandEvidenceHistory applies the native-only
// command-evidence history with the native runner.
func installReferenceAPIKeyCommandEvidenceHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet) {
	t.Helper()
	source, err := stores.APIKeyCommandEvidenceMigrationSource()
	if err != nil {
		t.Fatal("read the native API-key command-evidence source", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.APIKeyCommandEvidenceMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native API-key command-evidence history", err)
	}
}

// proveReferenceAPIKeyCommandEvidenceReadiness proves readiness names a
// missing evidence age index and recovers once it is back.
func proveReferenceAPIKeyCommandEvidenceReadiness(t *testing.T, ctx context.Context, f liveStores, server *reference.Server) {
	t.Helper()
	const missing = reference.ReadinessCode("api_key_command_evidence_missing")
	if ready := server.Readiness(ctx); slices.Contains(ready.Failures, missing) {
		t.Fatal("readiness reported the installed evidence index missing", ready.Failures)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity_api_keys.identity_api_keys_command_effects_age RENAME TO command_effects_age_fixture_missing`); err != nil {
		t.Fatal(err)
	}
	absent := server.Readiness(ctx)
	if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity_api_keys.command_effects_age_fixture_missing RENAME TO identity_api_keys_command_effects_age`); err != nil {
		t.Fatal(err)
	}
	if absent.Ready || !slices.Equal(absent.Failures, []reference.ReadinessCode{missing}) {
		t.Fatal("readiness did not name the missing evidence index", absent.Failures)
	}
	if ready := server.Readiness(ctx); slices.Contains(ready.Failures, missing) {
		t.Fatal("readiness kept the restored evidence index missing", ready.Failures)
	}
}
