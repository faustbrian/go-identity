//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func referenceSSOProviderDeletionOrganizationSelection(t *testing.T, ctx context.Context, features reference.FeatureSet,
	org organization.ID, operator organization.Authentication, until time.Time,
) reference.SSOProviderDeletionOrganizationConfiguration {
	t.Helper()
	actor, epoch := referenceSSOProviderDeletionAuditOperator(t, ctx, features, operator)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x21, 0x84, 0x53})
	if err != nil {
		t.Fatal(err)
	}
	// This bounds current operator authorization, not the original cascade lifetime.
	return reference.SSOProviderDeletionOrganizationConfiguration{
		Authorization: referenceSSOProviderDeletionAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, org, epoch, until)},
		Signing: ssopg.ProviderDeletionOrganizationAcknowledgementConfig{CurrentKeyVersion: 7,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}},
	}
}

type referenceSSOProviderDeletionOrganizationHistory struct {
	target    string
	preserved string
}

func prepareReferenceSSOProviderDeletionOrganizationHistory(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, org organization.ID, provider sso.ProviderID,
	ownerAuth, targetAuth organization.Authentication,
) referenceSSOProviderDeletionOrganizationHistory {
	t.Helper()
	owner, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, ownerAuth)
	target, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, targetAuth)
	if owner.TenantID != target.TenantID || owner.UserID == target.UserID || owner.SessionID == target.SessionID {
		t.Fatal("historical role target must be an independently registered and authenticated organization member")
	}
	// These are test-owned historical role-provenance rows, not account,
	// membership or operator-authority setup. Both actual users and their grants
	// of organization membership come from the genuine registration fixture.
	args := []any{owner.TenantID, org, provider, target.UserID}
	if _, err := f.pool.Raw().Exec(ctx, `SELECT organization.project_provider_role_source(
 tenant_id,organization_id,provider_id,metadata_version,COALESCE(metadata_mapping_version,mapping_version),enabled)
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, args[:3]...); err != nil {
		t.Fatal("project the actual enabled provider before recording its historic role link", err)
	}
	var eligible bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT enabled AND deletion_cascade_id IS NULL FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3)
 AND (SELECT active AND deletion_cascade_id IS NULL FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3)
 AND (SELECT state='active' FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$4)`, args...).Scan(&eligible); err != nil || !eligible {
		t.Fatal("historic fixture requires a genuinely enabled provider and the actual active member", err)
	}
	for _, statement := range []string{
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 VALUES($1,$2,'deletion-history-reader','Deletion history reader',1,'active','[]')`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 VALUES($1,$2,'deletion-independent-provider',1,1,true)`,
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,
 provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids)
 SELECT m.tenant_id,m.organization_id,m.user_id,s.provider_id,s.generation,s.mapping_version,m.version,
 now(),now(),ARRAY['deletion-history-reader']
 FROM organization.memberships m JOIN organization.provider_role_sources s USING(tenant_id,organization_id)
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND s.provider_id=$3 AND m.user_id=$4`,
	} {
		parameters := args[:2]
		if strings.Contains(statement, "$4") {
			parameters = args
		}
		if _, err := f.pool.Raw().Exec(ctx, statement, parameters...); err != nil {
			t.Fatal("record finite test-owned historic provider-role provenance", err)
		}
	}
	independent := append([]any(nil), args...)
	independent[2] = "deletion-independent-provider"
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,
 provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids)
 SELECT m.tenant_id,m.organization_id,m.user_id,s.provider_id,s.generation,s.mapping_version,m.version,
 now(),now(),ARRAY['deletion-history-reader']
 FROM organization.memberships m JOIN organization.provider_role_sources s USING(tenant_id,organization_id)
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND s.provider_id=$3 AND m.user_id=$4`, independent...); err != nil {
		t.Fatal("record the unrelated active role contribution for the same actual member", err)
	}
	var exact bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)=1 AND bool_and(retired_deletion_cascade_id IS NULL
 AND cardinality(role_ids)=1 AND role_ids[1]='deletion-history-reader')
 FROM organization.provider_role_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND user_id=$4`, args...).Scan(&exact); err != nil || !exact {
		t.Fatal("finite retirement fixture did not establish exactly one active original contribution", err)
	}
	return referenceSSOProviderDeletionOrganizationHistory{target: string(target.UserID),
		preserved: referenceSSOProviderDeletionOrganizationHistoryState(t, ctx, f, org)}
}

func referenceSSOProviderDeletionOrganizationHistoryState(t *testing.T, ctx context.Context, f liveStores, org organization.ID) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id) FROM organization.memberships m WHERE tenant_id=$1 AND organization_id=$2),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY role_id) FROM organization.custom_roles r WHERE tenant_id=$1 AND organization_id=$2),
 'bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY user_id,role_id) FROM organization.role_bindings b WHERE tenant_id=$1 AND organization_id=$2),
 'grants',(SELECT jsonb_agg(to_jsonb(g)-'retired_deletion_cascade_id' ORDER BY user_id,provider_id) FROM organization.provider_role_grants g WHERE tenant_id=$1 AND organization_id=$2),
 'independent_source',(SELECT to_jsonb(s) FROM organization.provider_role_sources s WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='deletion-independent-provider'))::text`, otpTenant, org).Scan(&state); err != nil {
		t.Fatal("observe original memberships, all grant provenance and unrelated active source", err)
	}
	return state
}

func proveReferenceSSOProviderDeletionOrganization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	org organization.ID, provider sso.ProviderID, cascade organization.CascadeID, generation uint64,
	operator organization.Authentication, signing ssopg.ProviderDeletionOrganizationAcknowledgementConfig,
	history referenceSSOProviderDeletionOrganizationHistory,
) {
	t.Helper()
	actor, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, operator)
	if string(actor.UserID) == history.target {
		t.Fatal("organization retirement operator must be independent of the historical role target")
	}
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil || len(rawCascade) != 16 || generation != 1 || before.cascadeState != "pending" ||
		before.pending != 9 || before.consumers != 9 || !bytes.Equal(before.cascadeID, rawCascade) {
		t.Fatal("organization acceptance requires the original browser-admitted pending nine-consumer generation")
	}
	defer clear(rawCascade)
	var originalWire, fingerprint []byte
	var trigger string
	var deadline time.Time
	var contractVersion uint32
	if err := f.pool.Raw().QueryRow(ctx, `SELECT e.binding,c.trigger_event_id,c.deadline,u.contract_version,u.contract_fingerprint
 FROM sso_providers.provider_deletion_cascades c
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE c.cascade_id=$1 AND c.generation=$2 AND u.consumer_id='organization'
 AND e.tenant_id=$3 AND e.organization_id=$4 AND e.provider_id=$5`, rawCascade, generation, actor.TenantID, org, provider).
		Scan(&originalWire, &trigger, &deadline, &contractVersion, &fingerprint); err != nil {
		t.Fatal("observe the browser's actual command lineage and frozen organization contract", err)
	}
	defer clear(originalWire)
	var original identity.CommandBinding
	if json.Unmarshal(originalWire, &original) != nil || original.CommandID == "" || original.UserID == actor.UserID ||
		original.TenantID != actor.TenantID || original.OperationID != "identity.sso.provider.delete" || original.RecordID != string(provider) {
		t.Fatal("organization operator did not retain the independent original browser deletion lineage")
	}
	handle, err := features.SSOProviderDeletionOrganization()
	if err != nil {
		t.Fatal("selected graph did not expose its narrow organization consumer port", err)
	}
	scope := reference.SSOProviderDeletionOrganizationScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	retired, err := handle.Retire(ctx, scope, 0, "")
	if err != nil || retired.Command.Outcome != identity.CommitOutcomeCommitted || retired.Command.Binding.UserID != actor.UserID ||
		retired.Command.Binding.CommandID == original.CommandID || retired.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 1, Retired: 1, Exhausted: true}) {
		t.Fatal("Reference organization port did not retire the one exact historical contribution", err)
	}
	progress, err := handle.Observe(ctx, scope)
	if err != nil || progress != (ssopg.ProviderDeletionOrganizationProgress{Revision: 1, Exhausted: true}) {
		t.Fatal("Reference organization observation did not retain the native exhausted revision", err)
	}
	if observed := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(observed, before) {
		t.Fatal("retirement or observation prematurely applied a consumer or changed original admission")
	}
	applied, err := handle.Apply(ctx, scope, "")
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || applied.Command.Binding.UserID != actor.UserID ||
		applied.Command.Binding.CommandID == retired.Command.Binding.CommandID || !applied.Acknowledgement.Valid() {
		t.Fatal("Reference organization port did not apply the actual terminal native retirement receipt", err)
	}
	wire, err := applied.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, signing.Keys[signing.CurrentKeyVersion])
	if err != nil {
		t.Fatal("authenticate the signed receipt returned by the real native organization owner", err)
	}
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(cascade) || record.Generation != generation || record.ConsumerID != "organization" ||
		record.ContractVersion != contractVersion || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		record.EventID != trigger || record.EventSchemaMajor != 1 || record.EventSchemaMinor != 0 ||
		record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.Status != identity.LifecycleAcknowledgementApplied ||
		record.LimitationCode != "" || record.EvidenceKeyVersion != signing.CurrentKeyVersion {
		t.Fatal("organization acknowledgement did not bind the exact original trigger, generation and terminal revision")
	}
	rawRetired, err := base64.RawURLEncoding.Strict().DecodeString(string(retired.Command.Binding.CommandID))
	if err != nil || len(rawRetired) != 16 {
		t.Fatal("retirement lost its original native command identity")
	}
	defer clear(rawRetired)
	rawApplied, err := base64.RawURLEncoding.Strict().DecodeString(string(applied.Command.Binding.CommandID))
	if err != nil || len(rawApplied) != 16 {
		t.Fatal("application lost its original native command identity")
	}
	defer clear(rawApplied)
	assertOrganizationOnly := func() {
		t.Helper()
		want := before
		want.pending--
		if observed := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(observed, want) ||
			referenceSSOProviderDeletionOrganizationHistoryState(t, ctx, f, org) != history.preserved {
			t.Fatal("organization application changed original admission, memberships or unrelated role provenance")
		}
		var exact bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='applied' AND applied_command_id=$2 AND applied_at IS NOT NULL
 AND organization_ack_batch_command_id=$3 AND organization_ack_key_version=$4 AND organization_acknowledgement=$5
 AND contract_version=$6 AND contract_fingerprint=$7 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='organization')
 AND (SELECT count(*)=8 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL) FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id<>'organization')
 AND (SELECT state='pending' AND deadline=$8 FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1 AND generation=1)
 AND (SELECT count(*)=1 AND bool_and(retired_deletion_cascade_id=$1) FROM organization.provider_role_grants WHERE tenant_id=$9 AND organization_id=$10 AND provider_id=$11 AND user_id=$12)
 AND (SELECT NOT active AND deletion_cascade_id=$1 FROM organization.provider_role_sources WHERE tenant_id=$9 AND organization_id=$10 AND provider_id=$11)
 AND (SELECT count(*)=1 AND bool_and(retired_deletion_cascade_id IS NULL) FROM organization.provider_role_grants WHERE tenant_id=$9 AND organization_id=$10 AND provider_id='deletion-independent-provider' AND user_id=$12)
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$9 AND state='committed' AND purpose='identity.sso.provider-deletion.organization-role-retire')
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$9 AND state='committed' AND purpose='identity.sso.provider-deletion.apply-organization-ack')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$9 AND action='identity.sso.provider-deletion.organization-role-retire' AND outcome=1)
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$9 AND action='identity.sso.provider-deletion.apply-organization-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM public.outbox_messages WHERE topic='sso.provider_organization.applied.v1')
 AND NOT EXISTS(SELECT 1 FROM public.outbox_messages WHERE topic='enterprise_provider.deleted.v1')`,
			rawCascade, rawApplied, rawRetired, signing.CurrentKeyVersion, wire, contractVersion, fingerprint, deadline,
			actor.TenantID, org, provider, history.target).Scan(&exact); err != nil || !exact {
			t.Fatal("organization consumer duplicated effects, altered original lifetime or claimed whole-cascade settlement", err)
		}
	}
	assertOrganizationOnly()
	for range 2 {
		reconstructed, err := features.SSOProviderDeletionOrganization()
		if err != nil {
			t.Fatal(err)
		}
		repeated, err := reconstructed.Retire(ctx, scope, 0, "")
		if err != nil || !reflect.DeepEqual(repeated, retired) {
			t.Fatal("organization retry replaced the original retirement command or finite batch", err)
		}
		reobserved, err := reconstructed.Observe(ctx, scope)
		if err != nil || reobserved != progress {
			t.Fatal("organization retry changed the exhausted native progress", err)
		}
		reapplied, err := reconstructed.Apply(ctx, scope, "")
		if err != nil || !reflect.DeepEqual(reapplied, applied) {
			t.Fatal("organization retry replaced the original application command or signed receipt", err)
		}
		repeatedWire, err := reapplied.Acknowledgement.MarshalBinary()
		unchanged := err == nil && bytes.Equal(wire, repeatedWire)
		clear(repeatedWire)
		if !unchanged {
			t.Fatal("organization retry changed the canonical durable signed acknowledgement")
		}
		assertOrganizationOnly()
	}
}
