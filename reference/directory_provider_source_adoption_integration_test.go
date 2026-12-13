//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type referenceDirectoryProviderSourceAdoptionSetupPolicy struct{ referenceEnterpriseOIDCPolicy }

func (p referenceDirectoryProviderSourceAdoptionSetupPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	subject, resource := d.Request.Subject, d.Request.Resource
	if d.Request.Tenant == otpTenant && d.PolicyRevision == 9 && subject.Kind == authorization.SubjectUser &&
		(d.Request.Action == "identity.sso.provider.update" || d.Request.Action == "identity.sso.provider.update.recover") &&
		(resource.Type == "identity.user" && resource.ID == authorization.ResourceID(subject.ID) ||
			resource.Type == "identity.request-admission" && resource.ID == "identity.sso.provider.update") {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return p.referenceEnterpriseOIDCPolicy.Decide(ctx, d)
}

func proveReferenceDirectoryProviderSourceAdoption(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig,
	original reference.FeatureSet, bearer, cookieAsBearer auth.BearerCredential, trusted organization.ID,
	provider string, policy referenceSSOProviderEnableAuthorization,
) {
	t.Helper()
	if service, err := original.DirectoryProviderSourceAdoption(); service != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("ordinary initialized graph exposed provider-source adoption", err)
	}
	type providerState struct {
		row              string
		enabled          bool
		version, mapping uint64
	}
	observeProvider := func() providerState {
		t.Helper()
		var found providerState
		var version, mapping string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(p)-ARRAY['deletion_cascade_id','deletion_legal_hold','deletion_legal_hold_version'])::text,enabled,metadata_version::text,
 COALESCE(metadata_mapping_version,mapping_version)::text FROM sso_providers.providers p
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(trusted), provider).
			Scan(&found.row, &found.enabled, &version, &mapping); err != nil {
			t.Fatal("read the real enabled provider before projection-only adoption", err)
		}
		var err error
		found.version, err = strconv.ParseUint(version, 10, 64)
		if err != nil {
			t.Fatal("decode native provider version", err)
		}
		found.mapping, err = strconv.ParseUint(mapping, 10, 64)
		if err != nil {
			t.Fatal("decode native provider mapping version", err)
		}
		return found
	}
	before := observeProvider()
	if !before.enabled || before.version != 3 || before.mapping == 0 {
		t.Fatal("adoption witness requires the formerly enabled installed OIDC v3 provider")
	}
	selected := c
	selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
	selected.DirectoryProviderSourceAdoption = &reference.DirectoryProviderSourceAdoptionConfiguration{
		TenantID: otpTenant, OrganizationID: string(trusted), PolicyID: "reference-provider-source-adoption",
		KeyReference: "issue-envelope", Authorization: policy,
	}
	compose := func(phase reference.DirectoryRoleInventorySchema) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		stores, err := reference.ComposeStoresWithDirectoryProviderSourceAdoption(selected, deps, phase)
		if err != nil {
			t.Fatal("compose the actual explicit provider-source adoption profile", err)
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
		workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(stores, providers, workers)
		if err != nil {
			t.Fatal(err)
		}
		return stores, features
	}
	modules := []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"}
	apply := func(stores reference.StoreSet, key string) {
		t.Helper()
		request := applyRequest(t, ctx, stores, modules)
		request.CommandID, request.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, key)
		if len(request.Plan.Steps) == 0 {
			t.Fatal("adoption's explicit migration phase selected no native history")
		}
		if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("apply the actual separately selected adoption migration phase", err)
		}
	}
	expansion, preparing := compose(reference.DirectoryRoleInventoryExpand)
	if service, err := preparing.DirectoryProviderSourceAdoption(); service != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("Expand exposed a provider-source adoption handle", err)
	}
	apply(expansion, "reference-provider-source-adoption-expand")
	if err := preparing.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("Expand enabled feature traffic before native history validation", err)
	}
	countSources := func() int64 {
		t.Helper()
		var count int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM organization.provider_role_sources
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(trusted), provider).Scan(&count); err != nil {
			t.Fatal("read exact provider-source projection count", err)
		}
		return count
	}
	assertUntouched := func() {
		t.Helper()
		if observeProvider() != before || countSources() != 0 {
			t.Fatal("composition, migration or denied admission changed the enabled predecessor or backfilled its source")
		}
	}
	assertUntouched()
	validation, features := compose(reference.DirectoryRoleInventoryValidate)
	apply(validation, "reference-provider-source-adoption-validate")
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the real validated provider-source adoption graph", err)
	}
	service, err := features.DirectoryProviderSourceAdoption()
	if err != nil || service == nil {
		t.Fatal("explicit validated adoption graph did not expose its Go handle", err)
	}
	assertUntouched()
	request := ssopg.ProviderRoleSourceAdoptionRequest{ProviderID: provider, ExpectedVersion: before.version,
		MappingVersion: before.mapping, IdempotencyKey: enterpriseKey(t, "reference-provider-source-adoption-original")}
	denied, err := service.Adopt(ctx, organization.Authentication{TenantID: otpTenant, Bearer: cookieAsBearer}, "127.0.0.1", request)
	if !errors.Is(err, sso.ErrForbidden) || denied.Adopted || denied.Completion.Binding.CommandID != "" {
		t.Fatal("native adoption relabeled an actual browser cookie as a password bearer", err)
	}
	assertUntouched()
	authentication := organization.Authentication{TenantID: otpTenant, Bearer: bearer}
	adopted, err := service.Adopt(ctx, authentication, "127.0.0.1", request)
	if err != nil || !adopted.Adopted || adopted.Completion.Outcome != identity.CommitOutcomeCommitted ||
		adopted.Completion.Binding.CommandID == "" || adopted.Completion.AuditEventID == "" ||
		adopted.Completion.Binding.TenantID != otpTenant || adopted.Completion.Binding.RecordID != provider ||
		adopted.Completion.Feature == nil || adopted.Completion.Feature.BeforeVersion != 0 || adopted.Completion.Feature.AfterVersion != before.version ||
		adopted.Completion.Feature.Operation.VersionPolicy != identity.FeatureVersionSnapshotImport {
		t.Fatal("real password bearer did not commit the exact projection-only source import", err)
	}
	var tenant, org, sourceProvider string
	var generation, mapping string
	var active bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT tenant_id,organization_id,provider_id,generation::text,mapping_version::text,active
 FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		otpTenant, string(trusted), provider).Scan(&tenant, &org, &sourceProvider, &generation, &mapping, &active); err != nil ||
		tenant != string(otpTenant) || org != string(trusted) || sourceProvider != provider || generation != strconv.FormatUint(before.version, 10) ||
		mapping != strconv.FormatUint(before.mapping, 10) || !active {
		t.Fatal("adoption did not project the exact enabled provider scope, generation and mapping", err)
	}
	if observeProvider() != before || countSources() != 1 {
		t.Fatal("source adoption modified the provider row or duplicated its source")
	}
	_, reconstructed := compose(reference.DirectoryRoleInventoryValidate)
	if err := reconstructed.Initialize(ctx); err != nil {
		t.Fatal("initialize the freshly reconstructed validated adoption graph", err)
	}
	recovered, err := reconstructed.DirectoryProviderSourceAdoption()
	if err != nil {
		t.Fatal(err)
	}
	replay, err := recovered.Adopt(ctx, authentication, "127.0.0.1", request)
	if err != nil || !replay.Adopted || replay.Completion.Outcome != identity.CommitOutcomeCommitted ||
		replay.Completion.Binding != adopted.Completion.Binding || replay.Completion.AuditEventID != adopted.Completion.AuditEventID {
		t.Fatal("reconstructed Validate graph did not recover the original keyed adoption receipt", err)
	}
	fresh := request
	fresh.IdempotencyKey = enterpriseKey(t, "reference-provider-source-adoption-fresh")
	if result, err := recovered.Adopt(ctx, authentication, "127.0.0.1", fresh); !errors.Is(err, sso.ErrConflict) || result.Adopted || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("fresh key adopted an already existing source", err)
	}
	if observeProvider() != before || countSources() != 1 {
		t.Fatal("reconstruction, exact replay or new-key conflict changed the provider or source count")
	}
	command, err := base64.RawURLEncoding.DecodeString(string(adopted.Completion.Binding.CommandID))
	if err != nil {
		t.Fatal("adoption returned an invalid native command identity")
	}
	var audits, events int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=$1 AND r.tenant_id=$2 AND r.action='identity.sso.provider.update' AND r.outcome=1
  AND r.subject_type='sso_provider_role_source' AND r.subject_id=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.command_id=$1 AND b.tenant_id=$2 AND m.topic='sso.provider_role_source_adopted.v1')`,
		command, otpTenant, provider).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
		t.Fatal("adoption and exact replay did not retain one atomic source audit and lifecycle effect", err)
	}
}
