//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

const referenceOrganizationPrivacyExportTest = "TestReferencePostgresOrganizationPrivacyExport"

// This qualifies only the native static Organization partition. Unrelated
// manifest slots retain the existing scoped fixture's synthetic controls; this
// does not qualify a complete 23-owner export or expose a privacy HTTP route.
func TestReferencePostgresOrganizationPrivacyExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true})
}

func configureReferenceOrganizationPrivacyExport(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if t.Name() != referenceOrganizationPrivacyExportTest && t.Name() != referenceOrganizationDirectoryPrivacyExportTest {
		return
	}
	c.OTP.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
	c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
}

func installReferenceOrganizationPrivacyExport(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	if t.Name() != referenceOrganizationPrivacyExportTest && t.Name() != referenceOrganizationDirectoryPrivacyExportTest {
		return
	}
	var organizations, memberships, identities int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization.organizations),
 (SELECT count(*) FROM organization.memberships),
 (SELECT count(*) FROM identity.users)`).Scan(&organizations, &memberships, &identities); err != nil || organizations != 0 || memberships != 0 || identities != 0 {
		t.Fatal("privacy histories must precede genuine identity and organization writes", err)
	}
	const first = 4600
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.CredentialMigrationSource{Base: source, Version: 11}
	source = kernel.AccountMigrationSource{Base: source, Version: 12}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: first}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: first + 2}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: first + 3}
	source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 4, ValidationVersion: first + 5}
	if t.Name() == referenceOrganizationDirectoryPrivacyExportTest {
		source = kernel.PrivacyExportObjectMigrationSource{Base: source, Version: first + 8}
		source = kernel.PrivacyExportObjectSealMigrationSource{Base: source, Version: first + 9, ValidationVersion: first + 10}
		source = kernel.PrivacyExportObjectPublicationMigrationSource{Base: source, Version: first + 11, ValidationVersion: first + 12}
	}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load original Organization export histories", err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install original Organization export history", migration.Name(), err)
			}
		}
	}
	for _, source := range []migrations.Source{
		organizationpg.PrivacyExportVisibilityMigrationSource{Version: first + 6},
		organizationpg.MembershipSubjectIndexMigrationSource{Version: first + 7},
	} {
		steps, err := source.Load(ctx)
		if err != nil || len(steps) != 1 {
			t.Fatal("load exact native Organization privacy predecessor", err)
		}
		// The all-state index's published concurrent migration must remain a
		// separate statement outside the visibility migration's transaction.
		if _, err := f.pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
			t.Fatal("install exact native Organization privacy predecessor", steps[0].Name(), err)
		}
	}
}

func proveReferenceOrganizationPrivacyExport(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	target := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "organization-privacy-subject")
	if owner.user == target.user {
		t.Fatal("Organization privacy requires distinct genuine owner and retained member")
	}
	mutate := func(path, key string, body any) organizationhttp.MutationResponse {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("genuine Organization privacy writer", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var result organizationhttp.MutationResponse
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(payload, &result) != nil || !result.Committed || result.Recovery == nil {
			t.Fatal("genuine Organization privacy mutation did not commit", path, response.StatusCode, readErr, closeErr)
		}
		return result
	}
	created := mutate("/v1/organization/create", "privacy-organization-create", map[string]string{
		"name": "Original portable organization", "slug": "privacy-original-organization",
	})
	if _, err := identity.ParseSubjectID(string(created.OrganizationID)); err != nil || created.AfterVersion != 1 {
		t.Fatal("native creator did not retain a canonical opaque organization", err)
	}
	added := mutate("/v1/organization/member/add", "privacy-organization-member-add", map[string]any{
		"organizationID": created.OrganizationID, "organizationVersion": created.AfterVersion,
		"userID": target.user, "role": "member", "memberVersion": uint64(0),
	})
	removed := mutate("/v1/organization/member/remove", "", map[string]any{
		"organizationID": created.OrganizationID, "organizationVersion": added.AfterVersion,
		"userID": target.user, "memberVersion": uint64(1),
	})
	var id, name, slug, role, state string
	var frontier uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.organization_id,o.name,o.slug,m.role,m.state,t.privacy_export_visibility
 FROM organization.organizations o JOIN organization.memberships m USING(tenant_id,organization_id)
 JOIN organization.tenant_locks t USING(tenant_id)
 WHERE o.tenant_id=$1 AND o.organization_id=$2 AND m.user_id=$3`, otpTenant, string(created.OrganizationID), string(target.user)).Scan(&id, &name, &slug, &role, &state, &frontier); err != nil || id != string(created.OrganizationID) || name != "Original portable organization" || slug != "privacy-original-organization" || role != string(organization.RoleMember) || state != "removed" || frontier <= 1 {
		t.Fatal("native writer did not retain the actual removed subject membership and visibility", err)
	}
	expected, err := json.Marshal([]any{
		struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Slug string `json:"slug,omitempty"`
		}{id, name, slug},
		struct {
			ID             string   `json:"id"`
			OrganizationID string   `json:"organization_id"`
			Roles          []string `json:"roles"`
		}{id, id, []string{role}},
	})
	if err != nil {
		t.Fatal(err)
	}
	projection, err := organizationpg.NewPrivacyExportSubjectContributor(organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 128, MaximumBytes: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{projection}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "organization" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xed})
	if err != nil {
		t.Fatal(err)
	}
	// Reuse only the incumbent native verification configuration. The detached
	// configuration must not select password-change or new HTTP routes.
	verification := c
	configureReferencePasswordProtection(t, &verification, origin)
	c.PasswordVerification = verification.PasswordVerification
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid {
		t.Fatal("original Organization export lost actual worker custody")
	}
	cut, selected := lease.Snapshot.Contributor("organization")
	if !selected || cut.ProjectionID != identity.PrivacyExportStagedSubjectV1 || cut.Checkpoint.Position != frontier || lease.Job.UserID != target.user || lease.Snapshot.Record().CommandID != staged.Intent.Binding.CommandID {
		t.Fatal("original request/recovery/claim lost the genuine Organization subject cut")
	}
	updated := mutate("/v1/organization/update", "privacy-organization-later-update", map[string]any{
		"organizationID": created.OrganizationID, "organizationVersion": removed.AfterVersion,
		"name": "Later organization name", "slug": "privacy-later-organization",
	})
	var currentFrontier uint64
	var currentName, currentSlug string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.name,o.slug,t.privacy_export_visibility
 FROM organization.organizations o JOIN organization.tenant_locks t USING(tenant_id)
 WHERE o.tenant_id=$1 AND o.organization_id=$2`, otpTenant, id).Scan(&currentName, &currentSlug, &currentFrontier); err != nil || updated.AfterVersion != removed.AfterVersion+1 || currentFrontier <= cut.Checkpoint.Position || currentName != "Later organization name" || currentSlug != "privacy-later-organization" {
		t.Fatal("later genuine Organization update did not advance live visibility", err)
	}
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "organization", uint64(len(expected)), &content)
	if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.RequestedCheckpoint != cut.Checkpoint || fragment.ObservedCheckpoint != cut.Checkpoint || fragment.ContentLength != uint64(len(expected)) || fragment.ContentDigest != sha256.Sum256(expected) || !bytes.Equal(content.Bytes(), expected) {
		t.Fatal("encrypted Organization fragment did not retain original metadata and actual subject membership", err)
	}
	if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected))); err != nil {
		t.Fatal("Organization fragment did not authenticate against its original sealed snapshot", err)
	}
}
