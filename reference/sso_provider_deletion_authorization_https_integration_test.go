//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/netip"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSSOProviderDeletionAuthorization(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true,
		ssoProviderDeletionHTTPS: true, ssoProviderDeletionOrganization: true, ssoProviderDeletionAuthorization: true})
}

func referenceSSOProviderDeletionAuthorizationSelection(t *testing.T, org *reference.SSOProviderDeletionOrganizationConfiguration) reference.SSOProviderDeletionAuthorizationConfiguration {
	t.Helper()
	if org == nil {
		t.Fatal("authorization application requires the selected organization proof verifier")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(8, [32]byte{0x73, 0x41})
	if err != nil {
		t.Fatal(err)
	}
	return reference.SSOProviderDeletionAuthorizationConfiguration{Authorization: org.Authorization,
		Signing: ssopg.ProviderDeletionAuthorizationAcknowledgementConfig{CurrentKeyVersion: 8,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{8: key}}}
}

func assertReferenceSSOProviderDeletionAuthorizationPending(t *testing.T, ctx context.Context, features reference.FeatureSet,
	operator organization.Authentication, provider sso.ProviderID, cascade organization.CascadeID, generation uint64,
) {
	t.Helper()
	h, err := features.SSOProviderDeletionAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.Apply(ctx, reference.SSOProviderDeletionAuthorizationScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}, "")
	if err == nil || out.Acknowledgement.Valid() {
		t.Fatal("missing organization terminal proof became authorization application", err)
	}
	organizationOwner, err := features.SSOProviderDeletionOrganization()
	if err != nil {
		t.Fatal(err)
	}
	retired, err := organizationOwner.Retire(ctx, reference.SSOProviderDeletionOrganizationScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}, 0, "")
	if err != nil || retired.Command.Outcome != identity.CommitOutcomeCommitted || !retired.Batch.Exhausted {
		t.Fatal("establish the genuine exhausted role-retirement batch before organization application", err)
	}
	out, err = h.Apply(ctx, reference.SSOProviderDeletionAuthorizationScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}, "")
	if err == nil || out.Acknowledgement.Valid() {
		t.Fatal("an exhausted batch without applied organization proof became authorization application", err)
	}
}

func proveReferenceSSOProviderDeletionAuthorization(t *testing.T, ctx context.Context, f liveStores,
	features, unselected reference.FeatureSet, org organization.ID, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, operator organization.Authentication,
	signing ssopg.ProviderDeletionAuthorizationAcknowledgementConfig, reconstruct func() reference.FeatureSet,
) {
	t.Helper()
	if h, err := unselected.SSOProviderDeletionAuthorization(); h != nil || err == nil {
		t.Fatal("installed authorization schema selected an omitted runtime owner", err)
	}
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	if before.pending != 8 || before.cascadeState != "pending" {
		t.Fatal("expected only organization applied before authorization")
	}
	preserved := referenceSSOProviderDeletionOrganizationHistoryState(t, ctx, f, org)
	h, err := features.SSOProviderDeletionAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	scope := reference.SSOProviderDeletionAuthorizationScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	applied, err := h.Apply(ctx, scope, "")
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || !applied.Acknowledgement.Valid() {
		t.Fatal("authorization did not consume the actual native applied organization proof", err)
	}
	wire, err := applied.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, signing.Keys[signing.CurrentKeyVersion])
	if err != nil {
		t.Fatal(err)
	}
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(cascade) || record.Generation != generation || record.ConsumerID != "authorization" ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 ||
		record.EvidenceKeyVersion != signing.CurrentKeyVersion || record.LimitationCode != "" {
		t.Fatal("authorization receipt lost original deletion scope or exact native revision")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(applied.Command.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCommand)
	assertOnlyAuthorization := func() {
		t.Helper()
		want := before
		want.pending--
		if got := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(got, want) ||
			referenceSSOProviderDeletionOrganizationHistoryState(t, ctx, f, org) != preserved {
			t.Fatal("authorization altered admission or organization provenance")
		}
		var exact bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='applied' AND applied_command_id=$2 AND authorization_acknowledgement=$3
 AND authorization_ack_key_version=$4 AND authorization_ack_batch_command_id IS NOT NULL
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='authorization')
 AND (SELECT count(*)=7 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL)
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id NOT IN ('organization','authorization'))
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$5 AND state='committed' AND purpose='identity.sso.provider-deletion.apply-authorization-ack')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$5 AND action='identity.sso.provider-deletion.apply-authorization-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM public.outbox_messages WHERE topic='sso.provider_authorization.applied.v1')
 AND NOT EXISTS(SELECT 1 FROM public.outbox_messages WHERE topic='enterprise_provider.deleted.v1')`, raw, rawCommand, wire, signing.CurrentKeyVersion, otpTenant).Scan(&exact); err != nil || !exact {
			t.Fatal("authorization application duplicated effects, closed another consumer or terminalized deletion", err)
		}
	}
	assertOnlyAuthorization()
	// This constructs another complete Reference graph over the original database,
	// rather than merely obtaining another handle from the original graph.
	restarted := reconstruct()
	recovered, err := restarted.SSOProviderDeletionAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		replayed, err := recovered.Apply(ctx, scope, "")
		if err != nil || !reflect.DeepEqual(replayed, applied) {
			t.Fatal("reconstructed owner replaced original command or proof", err)
		}
		replayedWire, err := replayed.Acknowledgement.MarshalBinary()
		unchanged := err == nil && bytes.Equal(wire, replayedWire)
		clear(replayedWire)
		if !unchanged {
			t.Fatal("reconstructed owner changed retained acknowledgement bytes")
		}
		assertOnlyAuthorization()
	}
}
