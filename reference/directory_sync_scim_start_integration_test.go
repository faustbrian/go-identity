//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresDirectorySyncManagedSCIMStartHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directorySyncSCIMStart: true,
	})
}

type referenceDirectorySCIMStartBinding func(context.Context, reference.StoreConfiguration) reference.FeatureSet

func configureReferenceDirectorySyncSCIMStart(t *testing.T, c *reference.StoreConfiguration, deps reference.ReferenceDependencies, origin string) referenceDirectorySCIMSource {
	t.Helper()
	configureReferenceDirectorySync(t, c, origin, true)
	source := configureReferenceSCIMBulk(t, c, deps, origin)
	if string(source.config.Scope.OrganizationID) != c.DirectorySync.OrganizationID ||
		string(source.config.Scope.OrganizationID) != referenceDirectoryOrganization {
		t.Fatal("managed directory fixture selected different organization owners")
	}
	c.SCIMBulk = nil
	configureReferenceSCIMManagedRead(t, c, source)
	return source
}

func proveReferenceDirectorySyncSCIMStartHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, bind referenceDirectorySCIMStartBinding) {
	t.Helper()
	if bind == nil || c.DirectorySync == nil || c.HTTPManagedSCIMCreate == nil || len(cookies) != 1 || csrf == "" {
		t.Fatal("managed directory Start requires the selected owners and genuine browser session")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMCreate.Authorization.(*referenceManagedConnectionDeletePolicy)
	policy.base.mu.Lock()
	policy.base.actor = human.user
	policy.base.mu.Unlock()
	createReferenceSCIMOrganization(t, ctx, features, cookies, csrf, source)
	provisioning := c.HTTPManagedSCIMCreate.Provisioning
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: otpTenant, PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize managed directory provisioning authority", err)
	}
	call := func(method, path, body, key string, browser bool, want int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		if browser {
			request.AddCookie(cookies[0])
			if method == http.MethodPost {
				request.Header.Set("Origin", origin)
				request.Header.Set("X-CSRF-Token", csrf)
			}
		} else {
			request.Header.Set("Authorization", "Bearer "+human.auth.Bearer.Token())
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed directory HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != want {
			t.Fatalf("managed directory HTTPS %s: status %d, want %d; cleanup %v/%v", path, response.StatusCode, want, readErr, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" ||
			bytes.Contains(wire, []byte(cookies[0].Value)) || bytes.Contains(wire, []byte(csrf)) || bytes.Contains(wire, []byte(human.auth.Bearer.Token())) {
			t.Fatal("managed directory response changed or disclosed browser custody")
		}
		return wire
	}
	createBody := fmt.Sprintf(`{"organizationID":%q,"providerID":%q,"mappings":[{"source":"userName","target":%q,"writable":true}]}`,
		referenceDirectoryOrganization, referenceDirectoryProvider, provisioning.UserNameField)
	var issued struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
	}
	if json.Unmarshal(call(http.MethodPost, "/v1/scim/connection-create", createBody, "reference-directory-managed-source", false, http.StatusOK), &issued) != nil ||
		issued.Connection.ConnectionID == "" || issued.Connection.Version != 1 || issued.Bearer == "" {
		t.Fatal("managed directory source was not created by the actual HTTPS administrator")
	}
	native := referenceManagedUsersNative(t, c, source, referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate))
	managedScope := scim.Scope{
		TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: referenceDirectoryProvider,
		ConnectionID: string(issued.Connection.ConnectionID),
	}
	managedSource, err := native.SelectDirectoryStartSource(managedScope)
	if err != nil || managedSource == nil {
		t.Fatal("select the actual managed source through its native owner", err)
	}
	// Managed Create selects the canonical connection identity. Recomposition
	// binds that opaque owner; it must not reinterpret it as a configured source.
	directory := *c.DirectorySync
	directory.ConnectionID = string(issued.Connection.ConnectionID)
	directory.RequireSCIMSourceForStart = true
	directory.ManagedSCIMStartSource = managedSource
	c.DirectorySync = &directory
	features = bind(ctx, c)
	if _, err := features.Sessions(); err != nil {
		t.Fatal("rebound managed directory graph lost its original session owner", err)
	}
	_, err = f.pool.Raw().Exec(ctx, `INSERT INTO sso_providers.providers
	(tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
	metadata_version,metadata_configuration_envelope,metadata_mapping_version,enabled,enablement_proof,enablement_credential_generation)
	VALUES ($1,$2,$3,$4,$5,1,1,3,$5,2,true,$5,1)`, otpTenant, referenceDirectoryOrganization, referenceDirectoryProvider,
		bytes.Repeat([]byte{0x41}, 32), []byte("installed-provider-fixture"))
	if err != nil {
		t.Fatal("install pre-existing provider metadata for the managed source", err)
	}
	decode := func(wire []byte) referenceDirectoryProjection {
		t.Helper()
		var out referenceDirectoryProjection
		if json.Unmarshal(wire, &out) != nil || out.GenerationID == "" {
			t.Fatal("managed directory response lost its native generation")
		}
		return out
	}
	const start = `{"providerID":"reference-directory-provider","providerVersion":3,"mappingVersion":2,"mode":"apply"}`
	const originalKey = "reference-directory-managed-original-start"
	firstWire := call(http.MethodPost, "/v1/sso/directory-sync-start", start, originalKey, true, http.StatusOK)
	first := decode(firstWire)
	if first.ProviderID != referenceDirectoryProvider || first.Mode != "apply" || first.MappingVersion != 2 || first.Completion.Outcome != "committed" || first.Completion.CommandID != first.GenerationID {
		t.Fatal("active managed source did not admit the original browser Start")
	}
	statusPath := "/v1/sso/directory-sync-status?generationID=" + string(first.GenerationID)
	running := decode(call(http.MethodGet, statusPath, "", "", true, http.StatusOK))
	if running.State != "running" || running.Version != 1 {
		t.Fatal("Status did not observe the initial managed-source generation")
	}
	cancel := fmt.Sprintf(`{"generationID":%q,"expectedVersion":%d}`, first.GenerationID, running.Version)
	canceled := decode(call(http.MethodPost, "/v1/sso/directory-sync-cancel", cancel, "", true, http.StatusOK))
	if !canceled.Stopped || canceled.State != "canceled" || canceled.Completion.Outcome != "committed" {
		t.Fatal("cancel the original generation before testing fresh source admission")
	}
	final := decode(call(http.MethodGet, statusPath, "", "", true, http.StatusOK))
	if final.State != "canceled" || final.Version != running.Version+1 {
		t.Fatal("original generation remained active and could mask source rejection")
	}
	type effects struct {
		generations, starts, audits, events int
	}
	storedEffects := func() effects {
		t.Helper()
		var out effects
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
	(SELECT count(*) FROM sso_providers.directory_sync_generations WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4),
	(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.directory-sync-start' AND state='committed'),
	(SELECT count(*) FROM audit.records WHERE action='identity.sso.directory-sync-start' AND outcome=1),
	(SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.started.v1')`, otpTenant, referenceDirectoryOrganization,
			referenceDirectoryProvider, directory.ConnectionID).Scan(&out.generations, &out.starts, &out.audits, &out.events); err != nil {
			t.Fatal("observe actual directory generations and successful effects", err)
		}
		return out
	}
	before := storedEffects()
	if before != (effects{1, 1, 1, 1}) {
		t.Fatal("original browser Start did not commit exactly one generation and its required effects", before)
	}
	deleteBody := fmt.Sprintf(`{"connectionID":%q,"expectedVersion":1}`, issued.Connection.ConnectionID)
	var deletion struct {
		Deletion struct {
			LocalAuthorityDenied bool `json:"localAuthorityDenied"`
			Cascade              struct {
				CascadeID  string `json:"cascadeID"`
				Generation uint64 `json:"generation"`
				Status     string `json:"status"`
			} `json:"cascade"`
		} `json:"deletion"`
	}
	if json.Unmarshal(call(http.MethodPost, "/v1/scim/connection-delete", deleteBody, "", true, http.StatusOK), &deletion) != nil ||
		!deletion.Deletion.LocalAuthorityDenied || deletion.Deletion.Cascade.Status != "deletion-pending" || deletion.Deletion.Cascade.Generation != 1 {
		t.Fatal("real managed browser deletion did not establish pending local denial")
	}
	var pending, deletionCommands int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
	(SELECT count(*) FROM scim.connections c JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
	WHERE c.tenant_id=$1 AND c.connection_id=$2 AND c.state='deletion-pending' AND c.version=2 AND d.cascade_id=$3 AND d.state='pending'),
	(SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed')`,
		otpTenant, directory.ConnectionID, deletion.Deletion.Cascade.CascadeID).Scan(&pending, &deletionCommands); err != nil || pending != 1 || deletionCommands != 1 {
		t.Fatal("managed deletion did not persist its actual pending cascade and command", err)
	}
	restartedSource, err := native.SelectDirectoryStartSource(managedScope)
	if err != nil || restartedSource == nil {
		t.Fatal("reconstruct trusted source selection after managed deletion", err)
	}
	directory.ManagedSCIMStartSource = restartedSource
	bind(ctx, c)
	for range 2 {
		replayed := call(http.MethodPost, "/v1/sso/directory-sync-start", start, originalKey, true, http.StatusOK)
		if !bytes.Equal(replayed, firstWire) || decode(replayed) != first {
			t.Fatal("closed-source replay did not retain the exact original Start response")
		}
	}
	call(http.MethodPost, "/v1/sso/directory-sync-start", start, "reference-directory-managed-closed-source", true, http.StatusForbidden)
	if storedEffects() != before || decode(call(http.MethodGet, statusPath, "", "", true, http.StatusOK)) != final {
		t.Fatal("closed-source replay or fresh denial changed generations or successful Start effects")
	}

	directory.RequireSCIMSourceForStart = false
	directory.ManagedSCIMStartSource = nil
	bind(ctx, c)
	legacy := decode(call(http.MethodPost, "/v1/sso/directory-sync-start", start, "reference-directory-managed-legacy-opt-out", true, http.StatusOK))
	if legacy.GenerationID == first.GenerationID || legacy.Completion.Outcome != "committed" || legacy.Completion.CommandID != legacy.GenerationID || storedEffects() != (effects{2, 2, 2, 2}) {
		t.Fatal("explicit legacy opt-out no longer preserves unguarded Start semantics")
	}
}
