//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// TestReferencePostgresAPIKeyRetainedRevisionManagement adopts a retained
// revision over keys issued before it, then manages them through the
// Reference graph: an HTTPS quota reduction updates one under its own
// revision, and a rotation replaces the other with a current-revision key.
func TestReferencePostgresAPIKeyRetainedRevisionManagement(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyRetainedManagement: true, postgresBaseline: true})
}

func proveReferenceAPIKeyRetainedManagement(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	secretConfig := *c.HTTPAPIKey
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	_, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	issue := func(slug, name string) (apikey.Record, apikey.Secret) {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte("reference-retained-" + slug))
		if err != nil {
			t.Fatal(err)
		}
		issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: name, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
		if err != nil {
			t.Fatal("Reference key issuance before adoption", err)
		}
		record, ok := issued.Record()
		raw, revealErr := issued.Reveal()
		secret, parseErr := apikey.ParseSecret(raw)
		if !ok || revealErr != nil || parseErr != nil {
			t.Fatal("issued key not delivered")
		}
		return record, secret
	}
	quotaKey, quotaSecret := issue("quota", "retained quota")
	rotated, _ := issue("rotation", "retained rotation")

	c = referenceRetainedSelection(t, c, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
	c.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{Update: true, QuotaReduction: true, SecretNamespace: secretConfig.SecretNamespace, SecretKey: secretConfig.SecretKey}
	stores, selected := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	adoptReferenceRetained(t, ctx, f, stores, selected, c, "management")
	retained := c.APIKey.RetainedRevision.Configuration.Spec()
	current := c.APIKey.Configuration.Spec()
	if quotaKey.ConfigurationRevision != retained.Revision || rotated.ConfigurationRevision != retained.Revision {
		t.Fatal("the managed keys are not at the retained revision")
	}
	server, err := reference.NewServer(serverConfig, deps, selected)
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	api.Client().Timeout = 5 * time.Second
	wire, err := json.Marshal(map[string]any{"keyID": quotaKey.ID, "expectedVersion": quotaKey.Version, "name": quotaKey.Name, "permissions": slices.Clone(quotaKey.Grant), "quotaCapacity": uint64(2)})
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/apikey/update", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "retained-quota-original")
	r.Header.Set("Authorization", "Bearer "+caller.Bearer.Token())
	response, err := api.Client().Do(r)
	if err != nil {
		t.Fatal("retained quota HTTPS", err)
	}
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
	closeErr := response.Body.Close()
	var reduced referenceQuotaUpdateReply
	if readErr != nil || closeErr != nil || json.Unmarshal(payload, &reduced) != nil {
		t.Fatal("retained quota reply unreadable")
	}
	if response.StatusCode != 200 || !reduced.Committed || reduced.Quota == nil || reduced.Quota.Capacity != 2 || reduced.Key.Version != quotaKey.Version+1 {
		t.Fatal("Reference HTTPS did not reduce a retained key's quota", response.StatusCode, reduced.Error)
	}
	keys, err := selected.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	verification := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(id), TenantID: caller.TenantID, ConfigurationID: retained.ID, ConfigurationRevision: retained.Revision, Candidate: quotaKey.ID, Secret: quotaSecret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 2}
	if out, err := keys.VerifyAndConsume(ctx, verification); err != nil || out.Quota == nil || out.Quota.Capacity != 2 || out.Quota.Remaining != 0 {
		t.Fatal("the reduced retained key did not debit at its own revision under the new ceiling", err)
	}
	rotation, _ := identity.NewIdempotencyKey([]byte("reference-retained-rotate"))
	out, err := keys.Rotate(ctx, apikey.Rotation{Authentication: caller, IdempotencyKey: rotation, KeyID: rotated.ID, ExpectedVersion: rotated.Version, Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("Reference rotation of a retained key", err)
	}
	successor, ok := out.Record()
	if !ok || successor.PreviousID != rotated.ID || successor.ConfigurationRevision != current.Revision || !successor.ExpiresAt.Equal(rotated.ExpiresAt) {
		t.Fatal("the rotated successor is not a current-revision key with the original deadline")
	}
	raw, err := out.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(raw)
	if err != nil {
		t.Fatal(err)
	}
	id, _ = identity.NewCommandID()
	verification = apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(id), TenantID: caller.TenantID, ConfigurationID: current.ID, ConfigurationRevision: current.Revision, Candidate: successor.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	if verified, err := keys.VerifyAndConsume(ctx, verification); err != nil || verified.Result == nil {
		t.Fatal("the current-revision successor does not verify through Reference", err)
	}
}
