//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func referenceSSOProviderDeletionAuditOperator(t *testing.T, ctx context.Context, features reference.FeatureSet, authentication organization.Authentication) (session.SessionSpec, uint64) {
	t.Helper()
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(authentication.Bearer.Token())
	if err != nil {
		t.Fatal("operator must supply its own genuinely issued native bearer")
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := reader.Get(ctx, session.GetRequest{TenantID: authentication.TenantID, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now().UTC()) != nil {
		t.Fatal("independent audit operator bearer is not currently authenticated", err)
	}
	bound, err := read.Session.Bindings()
	if err != nil || bound.TenantID != otpTenant || bound.TenantID != authentication.TenantID || bound.UserID == "" ||
		bound.Authentication.Proof.Method != "password" || read.Session.CSRFState() != (session.CSRFState{}) {
		t.Fatal("audit operator is not its own native password bearer session", err)
	}
	authority, err := bound.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("audit operator has no genuine original authorization epoch", err)
	}
	return bound, authority.Authorization.Version
}

func referenceSSOProviderDeletionAuditSelection(t *testing.T, ctx context.Context, features reference.FeatureSet, org organization.ID,
	auditAuth, applicationAuth organization.Authentication, until time.Time,
) reference.SSOProviderDeletionAuditConfiguration {
	t.Helper()
	auditActor, auditEpoch := referenceSSOProviderDeletionAuditOperator(t, ctx, features, auditAuth)
	applicationActor, applicationEpoch := referenceSSOProviderDeletionAuditOperator(t, ctx, features, applicationAuth)
	if auditActor.UserID == applicationActor.UserID || auditActor.SessionID == applicationActor.SessionID {
		t.Fatal("audit and SSO application require distinct real operators and sessions")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x51, 0x84, 0x29})
	if err != nil {
		t.Fatal(err)
	}
	// This bounds only each current operator's policy observation. The original
	// admitted cascade deadline is immutable and is checked below after work.
	return reference.SSOProviderDeletionAuditConfiguration{
		AcknowledgementPolicy: referenceSSOProviderDeletionAuthorization{referenceSSOProviderUpdatePolicy(t, auditActor.UserID, org, auditEpoch, until)},
		ApplicationPolicy:     referenceSSOProviderDeletionAuthorization{referenceSSOProviderUpdatePolicy(t, applicationActor.UserID, org, applicationEpoch, until)},
		Signing: ssopg.ProviderDeletionAuditAcknowledgementConfig{CurrentKeyVersion: 7,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}},
	}
}

func proveReferenceSSOProviderDeletionAudit(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, org organization.ID,
	provider sso.ProviderID, cascade organization.CascadeID, generation uint64, auditAuth, applicationAuth organization.Authentication,
	signing ssopg.ProviderDeletionAuditAcknowledgementConfig,
) {
	t.Helper()
	auditActor, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, auditAuth)
	applicationActor, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, applicationAuth)
	if auditActor.UserID == applicationActor.UserID || auditActor.SessionID == applicationActor.SessionID {
		t.Fatal("audit and application did not retain distinct genuinely issued operator credentials")
	}
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil || len(rawCascade) != 16 || generation != 1 || before.cascadeState != "pending" || before.generation != "1" ||
		before.pending != 9 || before.consumers != 9 || !bytes.Equal(rawCascade, before.cascadeID) {
		t.Fatal("audit acceptance requires the actual original browser-admitted pending nine-consumer generation")
	}
	defer clear(rawCascade)
	var originalWire []byte
	var trigger string
	var deadline time.Time
	var contractVersion uint32
	err = f.pool.Raw().QueryRow(ctx, `SELECT e.binding,c.trigger_event_id,c.deadline,u.contract_version
 FROM sso_providers.provider_deletion_cascades c
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE c.cascade_id=$1 AND c.generation=1 AND u.consumer_id='audit'
 AND e.tenant_id=$2 AND e.organization_id=$3 AND e.provider_id=$4`, rawCascade, auditActor.TenantID, org, provider).
		Scan(&originalWire, &trigger, &deadline, &contractVersion)
	if err != nil {
		t.Fatal("observe the browser's actual original deletion and audit contract", err)
	}
	defer clear(originalWire)
	var original identity.CommandBinding
	if json.Unmarshal(originalWire, &original) != nil || original.CommandID == "" || original.TenantID != auditActor.TenantID ||
		original.OperationID != "identity.sso.provider.delete" || original.RecordID != string(provider) ||
		original.UserID == auditActor.UserID || original.UserID == applicationActor.UserID {
		t.Fatal("downstream audit operators did not retain the independent original browser deletion lineage")
	}
	handle, err := features.SSOProviderDeletionAudit()
	if err != nil {
		t.Fatal("selected initialized graph did not expose its narrow audit port", err)
	}
	request := reference.SSOProviderDeletionAuditRequest{Authentication: auditAuth, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	ack, err := handle.Acknowledge(ctx, request)
	if err != nil || ack.Command.Outcome != identity.CommitOutcomeCommitted || ack.Command.Binding.UserID != auditActor.UserID ||
		ack.Command.Binding.CommandID == original.CommandID || !ack.Acknowledgement.Valid() {
		t.Fatal("Reference audit port did not commit the original browser deletion receipt for the real operator", err)
	}
	wire, err := ack.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, signing.Keys[signing.CurrentKeyVersion])
	if err != nil {
		t.Fatal("authenticate the receipt actually returned by the native audit owner", err)
	}
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(cascade) || record.Generation != generation || record.ConsumerID != "audit" ||
		record.ContractVersion != contractVersion || record.EventID != trigger || record.Status != identity.LifecycleAcknowledgementApplied ||
		record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.EvidenceKeyVersion != signing.CurrentKeyVersion {
		t.Fatal("Reference audit receipt did not bind the exact original admitted generation, event and frozen contract")
	}
	store, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	retained, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, auditActor.TenantID,
		auditpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: string(org), ProviderID: string(provider), CascadeID: identity.CascadeID(cascade), Generation: generation}, signing.Keys)
	if err != nil || retained.CommandID != ack.Command.Binding.CommandID || retained.OriginalCommandID != original.CommandID || retained.Acknowledgement.Record() != record {
		t.Fatal("Reference acknowledgement did not retain the audit owner's actual durable original-deletion receipt", err)
	}
	if observed := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(observed, before) {
		t.Fatal("recording audit's receipt prematurely changed the provider owner consumer ledger")
	}
	application := request
	application.Authentication = applicationAuth
	applied, err := handle.Apply(ctx, application)
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || applied.Command.Binding.UserID != applicationActor.UserID ||
		applied.Command.Binding.CommandID == ack.Command.Binding.CommandID || applied.AcknowledgementCommandID != ack.Command.Binding.CommandID || applied.AppliedAt.IsZero() {
		t.Fatal("Reference application port did not apply exactly the signed audit receipt for the independent SSO operator", err)
	}
	rawAck, err := base64.RawURLEncoding.Strict().DecodeString(string(ack.Command.Binding.CommandID))
	if err != nil || len(rawAck) != 16 {
		t.Fatal("audit acknowledgement lost its native command identity")
	}
	defer clear(rawAck)
	rawApplied, err := base64.RawURLEncoding.Strict().DecodeString(string(applied.Command.Binding.CommandID))
	if err != nil || len(rawApplied) != 16 {
		t.Fatal("audit application lost its native command identity")
	}
	defer clear(rawApplied)
	assertAuditOnly := func() {
		t.Helper()
		want := before
		want.pending--
		if observed := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(observed, want) {
			t.Fatal("audit application changed original provider denial, admission effects or another pending consumer")
		}
		var exact bool
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='applied' AND applied_command_id=$2 AND audit_ack_command_id=$3 AND audit_ack_digest=$4 AND applied_at=$5 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='audit')
 AND (SELECT count(*)=8 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL) FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id<>'audit')
 AND (SELECT state='pending' AND generation=1 AND deadline=$8 FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND (SELECT count(*)=1 FROM audit.sso_provider_deletion_acknowledgements WHERE tenant_id=$6 AND cascade_id=$1 AND acknowledgement=$9)
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider-deletion.audit-ack')
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider-deletion.apply-audit-ack')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$6 AND action='identity.sso.provider-deletion.audit-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$6 AND action='identity.sso.provider-deletion.apply-audit-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM public.outbox_messages WHERE topic='sso.provider_audit.acknowledged.v1')
 AND (SELECT count(*)=1 FROM public.outbox_messages WHERE topic='sso.provider_audit.applied.v1')
 AND NOT EXISTS(SELECT 1 FROM public.outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 AND (SELECT NOT enabled AND deletion_cascade_id=$1 FROM sso_providers.providers WHERE tenant_id=$6 AND organization_id=$7 AND provider_id=$10)`,
			rawCascade, rawApplied, rawAck, record.Digest[:], applied.AppliedAt, auditActor.TenantID, org, deadline, wire, provider).Scan(&exact)
		if err != nil || !exact {
			t.Fatal("Reference audit flow duplicated effects, altered original lifetime or claimed terminal cascade settlement", err)
		}
	}
	assertAuditOnly()
	for range 2 {
		reconstructed, err := features.SSOProviderDeletionAudit()
		if err != nil {
			t.Fatal(err)
		}
		repeated, err := reconstructed.Acknowledge(ctx, request)
		if err != nil || repeated.Command.Binding != ack.Command.Binding || repeated.Acknowledgement.Record() != record {
			t.Fatal("Reference audit repeat replaced the original command or signed receipt", err)
		}
		repeatedWire, err := repeated.Acknowledgement.MarshalBinary()
		unchanged := err == nil && bytes.Equal(wire, repeatedWire)
		clear(repeatedWire)
		if !unchanged {
			t.Fatal("Reference audit repeat changed the durable canonical signed receipt")
		}
		reapplied, err := reconstructed.Apply(ctx, application)
		if err != nil || !reflect.DeepEqual(reapplied, applied) {
			t.Fatal("Reference audit application repeat replaced the original acknowledgement, command or application time", err)
		}
		assertAuditOnly()
	}
}
