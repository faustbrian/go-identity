//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/netip"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresSSOProviderDeletionOIDCCredential(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, ssoProviderDeletionHTTPS: true, ssoProviderDeletionOIDCCredential: true,
	})
}

type referenceSSOOIDCCredentialHistory struct {
	rotation identity.CommandID
	sibling  string
}

func referenceSSOProviderDeletionOIDCCredentialSigning(t *testing.T) ssopg.ProviderDeletionSSOAcknowledgementConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(11, [32]byte{0x71, 0x93})
	if err != nil {
		t.Fatal(err)
	}
	return ssopg.ProviderDeletionSSOAcknowledgementConfig{
		CurrentKeyVersion: 11, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{11: key},
	}
}

func prepareReferenceSSOProviderDeletionOIDCCredential(t *testing.T, ctx context.Context, f liveStores,
	deps reference.ReferenceDependencies, setup *ssopg.ProviderService,
	org organization.ID, provider string,
) referenceSSOOIDCCredentialHistory {
	t.Helper()
	// This sibling is registered and provisioned through the same public native
	// owners, not inserted as a fabricated credential or deletion predecessor.
	sibling := referenceSSOProviderUpdateRegister(t, ctx, setup, string(org), "oidc")
	scoped, err := setup.ForOrganization(string(org))
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := ssopg.NewProviderCredentialsService(scoped, ssopg.ProviderCredentialsConfig{
		Authorization: referenceEnterpriseOIDCPolicy{}, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	var history referenceSSOOIDCCredentialHistory
	history.sibling = sibling
	for _, target := range []string{sibling, provider} {
		ingress, _, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, string(org), target, 1, 1, time.Minute)
		rotated, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{
			ProviderID: target, ExpectedVersion: 1, CommandID: enterpriseCommand(t), CredentialReference: ingress,
			OverlapPolicy: sso.NewNoCredentialOverlapPolicy(),
		})
		if err != nil || rotated.Version != 2 || !rotated.Active || rotated.ReconciliationRequired ||
			rotated.Completion.Outcome != identity.CommitOutcomeCommitted || rotated.Completion.Binding.CommandID == "" {
			t.Fatal("install the initial credential without enabling its provider", err)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(string(rotated.Completion.Binding.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		var original bool
		err = f.pool.Raw().QueryRow(ctx, `SELECT NOT p.enabled AND p.metadata_version=2
 AND p.enablement_credential_generation IS NULL
 AND EXISTS (SELECT 1 FROM sso_providers.credentials k WHERE
 (k.tenant_id,k.organization_id,k.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 AND k.generation=1 AND k.provider_version=2)
 AND EXISTS (SELECT 1 FROM sso_providers.credential_effects e JOIN identity.commands j ON j.command_id=$4
 WHERE e.command_id=$5 AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 AND e.generation=1 AND j.state='committed' AND j.purpose='identity.sso.provider.credentials-rotate')
 FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`,
			otpTenant, org, target, raw, string(rotated.Completion.Binding.CommandID)).Scan(&original)
		if err != nil || !original {
			t.Fatal("credential preparation lost committed native first-rotation provenance", err)
		}
		if target == provider {
			history.rotation = rotated.Completion.Binding.CommandID
		}
	}
	return history
}

func proveReferenceSSOProviderDeletionOIDCCredential(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, org organization.ID, provider sso.ProviderID, cascade organization.CascadeID,
	generation uint64, operator organization.Authentication, history referenceSSOOIDCCredentialHistory,
	signing ssopg.ProviderDeletionSSOAcknowledgementConfig, sessionSchema string,
) {
	t.Helper()
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	if before.enabled || before.version != "3" || before.generation != "1" || generation != 1 ||
		before.pending != 9 || before.consumers != 9 || before.cascadeState != "pending" {
		t.Fatal("credential retirement requires the actual never-enabled version-three pending deletion")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	sibling := referenceSSOProviderDeletionState(t, ctx, f, string(org), history.sibling)
	if sibling.enabled || sibling.version != "2" || len(sibling.cascadeID) != 0 {
		t.Fatal("independent native sibling was enabled or entered deletion")
	}
	preserved := referenceSSOOIDCCredentialPreservedState(t, ctx, f, org, provider, raw, sessionSchema)
	if count := referenceSSOOIDCCredentialCount(t, ctx, f, org, provider); count != 1 {
		t.Fatal("exact initial credential missing before retirement")
	}
	handle, err := features.SSOProviderDeletionOIDCCredential()
	if err != nil {
		t.Fatal("selected Reference graph did not expose native credential retirement", err)
	}
	scope := reference.SSOProviderDeletionOIDCCredentialScope{
		Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"), ProviderID: provider, CascadeID: cascade, Generation: generation,
	}
	retired, err := handle.Retire(ctx, scope, history.rotation, "")
	if err != nil || retired.Outcome != identity.CommitOutcomeCommitted || retired.Binding.CommandID == "" ||
		retired.Feature == nil || retired.Feature.Operation.OperationID != "identity.sso.provider-deletion.retire-oidc-credential" {
		t.Fatal("retirement did not commit through the selected native owner", err)
	}
	if referenceSSOOIDCCredentialCount(t, ctx, f, org, provider) != 0 ||
		!reflect.DeepEqual(referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)), before) ||
		referenceSSOOIDCCredentialPreservedState(t, ctx, f, org, provider, raw, sessionSchema) != preserved {
		t.Fatal("retirement failed to erase only the exact credential while preserving pending consumers and history")
	}
	afterRetirement := referenceSSOOIDCCredentialEffects(t, ctx, f)
	handle, err = features.SSOProviderDeletionOIDCCredential()
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := handle.Retire(ctx, scope, history.rotation, "")
	if err != nil || !reflect.DeepEqual(repeated, retired) || referenceSSOOIDCCredentialEffects(t, ctx, f) != afterRetirement {
		t.Fatal("credential retry changed its original committed command or repeated effects", err)
	}
	applied, err := handle.Acknowledge(ctx, scope, history.rotation, retired.Binding.CommandID, "")
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || applied.Command.Binding.CommandID == "" ||
		applied.Command.Feature == nil || applied.Command.Feature.Operation.OperationID != "identity.sso.provider-deletion.apply-sso-oidc-ack" ||
		!applied.Acknowledgement.Valid() {
		t.Fatal("selected owner did not persist its signed SSO-only acknowledgement", err)
	}
	wire, err := applied.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, signing.Keys[signing.CurrentKeyVersion])
	if err != nil {
		t.Fatal("native SSO acknowledgement is not authenticated by the selected key", err)
	}
	record := verified.Record()
	if record.ConsumerID != "sso" || record.CascadeID != identity.CascadeID(cascade) || record.Generation != generation ||
		record.ContractVersion != 1 || record.Status != identity.LifecycleAcknowledgementApplied ||
		record.EvidenceKeyVersion != signing.CurrentKeyVersion || record.EventID == "" ||
		record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.LimitationCode != "" ||
		record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventSchemaMajor != 1 || record.EventSchemaMinor != 0 {
		t.Fatal("signed acknowledgement lost its exact original consumer and cascade binding")
	}
	retirementRaw, err := base64.RawURLEncoding.Strict().DecodeString(string(retired.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	applicationRaw, err := base64.RawURLEncoding.Strict().DecodeString(string(applied.Command.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var stored, storedRetirement, storedApplication []byte
	var event string
	var occurred int64
	err = f.pool.Raw().QueryRow(ctx, `SELECT u.sso_acknowledgement,u.sso_ack_retirement_command_id,
 u.applied_command_id,c.trigger_event_id,(extract(epoch FROM u.applied_at)*1000000)::bigint
 FROM sso_providers.provider_deletion_consumers u JOIN sso_providers.provider_deletion_cascades c
 USING(cascade_id,generation) WHERE u.cascade_id=$1 AND u.generation=$2 AND u.consumer_id='sso'
 AND u.state='applied' AND u.sso_ack_key_version=$3`, raw, generation, signing.CurrentKeyVersion).
		Scan(&stored, &storedRetirement, &storedApplication, &event, &occurred)
	defer clear(stored)
	if err != nil || !bytes.Equal(stored, wire) || !bytes.Equal(storedRetirement, retirementRaw) ||
		!bytes.Equal(storedApplication, applicationRaw) || record.EventID != event || record.OccurredAtMicroseconds != occurred {
		t.Fatal("signed proof was not retained with its exact retirement, application, event and database time", err)
	}
	want := before
	want.pending--
	if !reflect.DeepEqual(referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)), want) ||
		!reflect.DeepEqual(referenceSSOProviderDeletionState(t, ctx, f, string(org), history.sibling), sibling) ||
		referenceSSOOIDCCredentialPreservedState(t, ctx, f, org, provider, raw, sessionSchema) != preserved {
		t.Fatal("SSO-only acknowledgement changed another consumer, sibling, history or aggregate deletion")
	}
	afterApplication := referenceSSOOIDCCredentialEffects(t, ctx, f)
	handle, err = features.SSOProviderDeletionOIDCCredential()
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := handle.Acknowledge(ctx, scope, history.rotation, retired.Binding.CommandID, "")
	if err != nil || !reflect.DeepEqual(replayed.Command, applied.Command) ||
		referenceSSOOIDCCredentialEffects(t, ctx, f) != afterApplication {
		t.Fatal("SSO acknowledgement retry changed its command or repeated durable effects", err)
	}
	replayedWire, err := replayed.Acknowledgement.MarshalBinary()
	defer clear(replayedWire)
	if err != nil || !bytes.Equal(replayedWire, wire) ||
		!reflect.DeepEqual(referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)), want) ||
		referenceSSOOIDCCredentialCount(t, ctx, f, org, provider) != 0 ||
		referenceSSOOIDCCredentialPreservedState(t, ctx, f, org, provider, raw, sessionSchema) != preserved {
		t.Fatal("SSO acknowledgement replay changed proof bytes or resurrected credential authority", err)
	}
}

func referenceSSOOIDCCredentialCount(t *testing.T, ctx context.Context, f liveStores, org organization.ID, provider sso.ProviderID) int {
	t.Helper()
	var count int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM sso_providers.credentials
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, org, provider).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func referenceSSOOIDCCredentialPreservedState(t *testing.T, ctx context.Context, f liveStores,
	org organization.ID, provider sso.ProviderID, cascade []byte, sessionSchema string,
) string {
	t.Helper()
	var state string
	sessionTable := pgx.Identifier{sessionSchema, "sessions"}.Sanitize()
	familyTable := pgx.Identifier{sessionSchema, "families"}.Sanitize()
	// Digests compare custody without exposing encrypted credentials. The
	// sibling credential, all rotation history and the other eight consumers
	// must stay byte-for-byte unchanged across both protected operations.
	err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT COALESCE(jsonb_agg(x ORDER BY x::text),'[]'::jsonb) FROM
  (SELECT jsonb_build_array(tenant_id,organization_id,provider_id,generation,provider_version,encode(sha256(envelope),'hex')) x
   FROM sso_providers.credentials WHERE NOT (tenant_id=$1 AND organization_id=$2 AND provider_id=$3)) k),
 (SELECT COALESCE(jsonb_agg(to_jsonb(e) ORDER BY e.command_id),'[]'::jsonb) FROM sso_providers.credential_effects e),
 (SELECT COALESCE(jsonb_agg(to_jsonb(u) ORDER BY u.cascade_id,u.generation,u.consumer_id),'[]'::jsonb)
   FROM sso_providers.provider_deletion_consumers u WHERE NOT(u.cascade_id=$4 AND u.consumer_id='sso')),
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM sso_providers.provider_deletion_cascades c),
 (SELECT jsonb_agg(to_jsonb(j) ORDER BY command_id) FROM identity.commands j WHERE purpose='identity.sso.provider.credentials-rotate'),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM `+sessionTable+` s),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM `+familyTable+` f)
 )::text`, otpTenant, org, provider, cascade).Scan(&state)
	if err != nil {
		t.Fatal("read preserved sibling custody, rotation history and independent consumer state", err)
	}
	return state
}

func referenceSSOOIDCCredentialEffects(t *testing.T, ctx context.Context, f liveStores) [5]int64 {
	t.Helper()
	var counts [5]int64
	err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM sso_providers.command_effects),
 (SELECT count(*) FROM audit.records),
 (SELECT count(*) FROM public.outbox_messages)`).Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4])
	if err != nil {
		t.Fatal("read bounded retry effect counts", err)
	}
	return counts
}
