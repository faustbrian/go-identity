//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	scimpg "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The caller must supply the actual exact-source DirectorySyncService, selected
// with ManagedConnectionService.SelectDirectoryStartSource and
// DirectorySyncService.WithManagedSCIMSource. No test signer is a substitute.
// Its provider must already exist and every source generation must be settled.
// DirectorySyncSourceRetirementMigrationSource must already be installed.
func acknowledgeReferenceSCIMDeletionActualSSOSource(t *testing.T, ctx context.Context,
	source referenceDirectorySCIMSource, directory *ssopg.DirectorySyncService,
	scope scimpg.ConnectionDeletionBulkScope,
) identity.LifecycleAcknowledgementV1 {
	t.Helper()
	if directory == nil || source.pool == nil {
		t.Fatal("terminal witness requires the actual selected SSO managed-source consumer")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(42, [32]byte{0x42, 0x28, 0x64})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := directory.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
		CurrentKeyVersion: 42, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{42: key},
	})
	if err != nil {
		t.Fatal("select the independently owned native SSO retirement producer", err)
	}
	requestKey := referenceSCIMFinalizationKey(t, "actual-sso-retirement")
	retired, err := selected.AcknowledgeSCIMDeletionDirectorySource(ctx, scope, requestKey)
	if err != nil || retired.CommandID == "" || !retired.Acknowledgement.Valid() {
		t.Fatal("retire the original managed source through its actual SSO owner", err)
	}
	assertReferenceSCIMMappingAcknowledgement(t, scope, "sso", key, retired.Acknowledgement)
	wire, err := retired.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	assertStored := func() {
		t.Helper()
		var stored []byte
		var command string
		var version uint32
		var occurredAt time.Time
		var commands, audits, events int
		if err := source.pool.Raw().QueryRow(ctx, `SELECT r.applied_command_id,r.acknowledgement,r.key_version,r.occurred_at,
 (SELECT count(*) FROM identity.commands c
  WHERE c.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.sso.directory-sync-scim-deletion-acknowledge'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
  AND a.outcome=1 AND a.action='identity.sso.directory-sync-scim-deletion-acknowledge'),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
  AND e.topic='sso.directory_sync.scim_deletion_acknowledged.v1')
 FROM sso_providers.directory_sync_source_retirements r
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.connection_id=$4
 AND r.cascade_id=$5 AND r.generation=$6`,
			string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), string(scope.Connection.ProviderID),
			string(scope.Connection.ProviderConnectionID), string(scope.CascadeID), scope.Generation).
			Scan(&command, &stored, &version, &occurredAt, &commands, &audits, &events); err != nil {
			t.Fatal("read the real exact-source SSO retirement and same-command effects", err)
		}
		defer clear(stored)
		if command != string(retired.CommandID) || !bytes.Equal(stored, wire) || version != 42 ||
			occurredAt.UnixMicro() != retired.Acknowledgement.Record().OccurredAtMicroseconds ||
			commands != 1 || audits != 1 || events != 1 {
			t.Fatal("SSO retirement did not retain the exact independently signed proof with one native command, audit and event")
		}
		assertReferenceSCIMFinalizationCommand(t, ctx, source, retired.CommandID,
			"identity.sso.directory-sync-scim-deletion-acknowledge", "sso-directory-sync-scim-deletion-ack-v1",
			string(scope.Connection.ProviderConnectionID), 0, 1)
	}
	assertStored()
	beforeReplay := referenceSCIMActualSSORetainedState(t, ctx, source, scope)
	for range 2 {
		restarted, err := directory.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
			CurrentKeyVersion: 42, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{42: key},
		})
		if err != nil {
			t.Fatal(err)
		}
		replay, err := restarted.AcknowledgeSCIMDeletionDirectorySource(ctx, scope, requestKey)
		if err != nil || replay.CommandID != retired.CommandID || replay.Acknowledgement.Record() != retired.Acknowledgement.Record() {
			t.Fatal("actual SSO original-key replay replaced the retirement command, proof or time", err)
		}
		replayedWire, err := replay.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(replayedWire, wire) {
			clear(replayedWire)
			t.Fatal("actual SSO original-key replay resealed its independently produced proof", err)
		}
		clear(replayedWire)
		assertStored()
		if referenceSCIMActualSSORetainedState(t, ctx, source, scope) != beforeReplay {
			t.Fatal("actual SSO exact replay changed local state, source retirement or native history")
		}
	}
	return retired.Acknowledgement
}

func referenceSCIMActualSSORetainedState(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource,
	scope scimpg.ConnectionDeletionBulkScope,
) string {
	t.Helper()
	var state string
	if err := source.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3),
 'generations',(SELECT jsonb_agg(to_jsonb(g) ORDER BY generation_id) FROM sso_providers.directory_sync_generations g
  WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4),
 'retirement',(SELECT to_jsonb(r) FROM sso_providers.directory_sync_source_retirements r
  WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4),
 'connection',(SELECT to_jsonb(c) FROM scim.connections c WHERE tenant_id=$1 AND connection_id=$4),
 'cascade',(SELECT to_jsonb(d) FROM scim.connection_delete_cascades d WHERE cascade_id=$5 AND generation=$6))::text`,
		string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), string(scope.Connection.ProviderID),
		string(scope.Connection.ProviderConnectionID), string(scope.CascadeID), scope.Generation).Scan(&state); err != nil {
		t.Fatal("snapshot the real SSO source and original pending SCIM deletion", err)
	}
	return state
}

func referenceSCIMFinalizationKey(t *testing.T, operation string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("reference-scim-finalization-" + operation))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func assertReferenceSCIMFinalizationCommand(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource,
	command identity.CommandID, operation, schema, recordID string, before, after uint64,
) {
	t.Helper()
	var wire []byte
	if err := source.pool.Raw().QueryRow(ctx, `SELECT result FROM identity.commands
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='committed'`, string(command)).Scan(&wire); err != nil {
		t.Fatal("read the original committed native command receipt", err)
	}
	defer clear(wire)
	var receipt identity.CommandResult
	if json.Unmarshal(wire, &receipt) != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted ||
		receipt.Binding.CommandID != command || receipt.Binding.TenantID != source.config.Scope.TenantID ||
		receipt.Binding.OperationID != operation || receipt.Binding.SchemaID != schema || receipt.Binding.SchemaVersion != 1 ||
		receipt.Binding.RecordID != recordID || receipt.Feature == nil || receipt.Feature.BeforeVersion != before || receipt.Feature.AfterVersion != after {
		t.Fatal("native receipt lost the exact command, tenant, operation, schema, source or version transition")
	}
}

// This snapshot deliberately excludes connection/cascade terminal fields and
// new terminal effects. It retains resources, identities, memberships, provider
// history, sibling connections and independently produced consumer evidence.
func referenceSCIMFinalizationRetainedState(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource,
	scope scimpg.ConnectionDeletionBulkScope,
) string {
	t.Helper()
	var state string
	if err := source.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a WHERE tenant_id=$1),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY connection_id,resource_id) FROM scim.users u WHERE tenant_id=$1),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY connection_id,resource_id) FROM scim.groups g WHERE tenant_id=$1),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY organization_id) FROM organization.organizations o WHERE tenant_id=$1),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m WHERE tenant_id=$1),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY connection_id) FROM scim.managed_connections m WHERE tenant_id=$1),
 'siblings',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c WHERE tenant_id=$1 AND connection_id<>$2),
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY provider_id) FROM sso_providers.providers p WHERE tenant_id=$1),
 'generations',(SELECT jsonb_agg(to_jsonb(g) ORDER BY generation_id) FROM sso_providers.directory_sync_generations g WHERE tenant_id=$1),
 'retirements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY connection_id) FROM sso_providers.directory_sync_source_retirements r WHERE tenant_id=$1),
 'scim',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_scim_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation) WHERE d.tenant_id=$1),
 'sso',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_sso_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation) WHERE d.tenant_id=$1),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_audit_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation) WHERE d.tenant_id=$1),
 'organization',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_organization_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation) WHERE d.tenant_id=$1))::text`,
		string(scope.Connection.TenantID), string(scope.Connection.ProviderConnectionID)).Scan(&state); err != nil {
		t.Fatal("snapshot retained native identities, resources, sibling and independent consumer custody", err)
	}
	return state
}

// Invoke only after the actual SSO producer above, the native acknowledgement
// receiver and all real material owners have completed. In particular, the old
// material-only wrapper's signer seam must not feed this terminal witness.
func proveReferenceSCIMConnectionDeletionFinalization(t *testing.T, ctx context.Context,
	features reference.FeatureSet, source referenceDirectorySCIMSource, human organizationTestHuman,
	scope scimpg.ConnectionDeletionStandalonePreparationInventoryScope, scimKey identity.LifecycleAcknowledgementEvidenceKey,
	originalAdmission []byte, replayOriginal func() []byte,
) scimpg.ConnectionDeletionSettlementResult {
	t.Helper()
	owner, err := features.SCIMConnectionDeletionFinalization()
	if err != nil || owner == nil || len(originalAdmission) == 0 || replayOriginal == nil {
		t.Fatal("obtain the explicitly selected graph-owned native finalization handle", err)
	}
	assertReferenceSCIMFinalizationActualSSOCustody(t, ctx, source, scope.Inventory)
	if !bytes.Equal(replayOriginal(), originalAdmission) {
		t.Fatal("exact original browser admission replay changed before finalization")
	}
	preserved := referenceSCIMFinalizationRetainedState(t, ctx, source, scope.Inventory)
	ready, err := owner.ObserveConnectionDeletionMaterialReady(ctx, human.auth, scope)
	if err != nil || !ready {
		t.Fatal("actual completed native material did not become ready through the trusted graph handle", err)
	}
	if referenceSCIMFinalizationRetainedState(t, ctx, source, scope.Inventory) != preserved {
		t.Fatal("detached material observation changed retained native custody")
	}
	assertReferenceSCIMFinalizationEffects(t, ctx, source, scope.Inventory, 0)
	foreign := scope
	foreign.Inventory.Generation++
	if out, err := owner.SettleConnectionDeletion(ctx, human.auth, foreign,
		referenceSCIMFinalizationKey(t, "foreign-generation")); err == nil || !reflect.DeepEqual(out, scimpg.ConnectionDeletionSettlementResult{}) {
		t.Fatal("terminal handle accepted a generation other than the original admitted source")
	}
	stale := scope
	stale.HoldRevision++
	if out, err := owner.AcknowledgeConnectionDeletionSCIM(ctx, human.auth, stale,
		referenceSCIMFinalizationKey(t, "unrecorded-hold")); err == nil || !reflect.DeepEqual(out, scimpg.ConnectionDeletionSCIMAcknowledgement{}) {
		t.Fatal("local consumer accepted an unrecorded clear-hold revision")
	}
	foreignAuthentication := human.auth
	foreignAuthentication.TenantID = "reference-foreign-tenant"
	if out, err := owner.SettleConnectionDeletion(ctx, foreignAuthentication, scope,
		referenceSCIMFinalizationKey(t, "foreign-tenant")); err == nil || !reflect.DeepEqual(out, scimpg.ConnectionDeletionSettlementResult{}) {
		t.Fatal("terminal handle accepted authentication from another tenant")
	}
	assertReferenceSCIMFinalizationEffects(t, ctx, source, scope.Inventory, 0)
	if out, err := owner.SettleConnectionDeletion(ctx, human.auth, scope,
		referenceSCIMFinalizationKey(t, "missing-local-scim-ack")); err == nil || !reflect.DeepEqual(out, scimpg.ConnectionDeletionSettlementResult{}) {
		t.Fatal("material readiness substituted for the remaining independently signed SCIM consumer")
	}
	assertReferenceSCIMFinalizationEffects(t, ctx, source, scope.Inventory, 0)
	ackKey := referenceSCIMFinalizationKey(t, "local-scim-ack")
	ack, err := owner.AcknowledgeConnectionDeletionSCIM(ctx, human.auth, scope, ackKey)
	if err != nil || ack.CommandID == "" || ack.HoldRevision != scope.HoldRevision {
		t.Fatal("commit the real local SCIM consumer through the graph-owned handle", err)
	}
	assertReferenceSCIMMappingAcknowledgement(t, scope.Inventory, "scim", scimKey, ack.Acknowledgement)
	assertReferenceSCIMFinalizationCommand(t, ctx, source, ack.CommandID,
		"identity.scim.connection-delete.scim-ack", "scim-connection-deletion-scim-ack-v1",
		string(scope.Inventory.Connection.ProviderConnectionID), 0, 1)
	assertReferenceSCIMFinalizationEffects(t, ctx, source, scope.Inventory, 0)
	preserved = referenceSCIMFinalizationRetainedState(t, ctx, source, scope.Inventory)
	key := referenceSCIMFinalizationKey(t, "settle")
	terminal, err := owner.SettleConnectionDeletion(ctx, human.auth, scope, key)
	if err != nil || terminal.CommandID == "" || len(terminal.EventID) != 64 || terminal.SettledAt.IsZero() ||
		terminal.HoldRevision != scope.HoldRevision || terminal.Version != scope.Inventory.AggregateVersion+1 {
		t.Fatal("four real consumers, completed native material and current clear hold did not settle the original source", err)
	}
	assertReferenceSCIMFinalizationTerminal(t, ctx, source, scope, terminal)
	assertReferenceSCIMFinalizationCommand(t, ctx, source, terminal.CommandID,
		"identity.scim.connection-delete.settle", "scim-connection-deletion-settlement-v1",
		string(scope.Inventory.Connection.ProviderConnectionID), scope.Inventory.AggregateVersion, terminal.Version)
	assertReferenceSCIMFinalizationEffects(t, ctx, source, scope.Inventory, 1)
	for range 2 {
		reopened, err := features.SCIMConnectionDeletionFinalization()
		if err != nil {
			t.Fatal(err)
		}
		replayed, err := reopened.SettleConnectionDeletion(ctx, human.auth, scope, key)
		if err != nil || !reflect.DeepEqual(replayed, terminal) {
			t.Fatal("original-key graph retry changed the terminal command, event, version, hold or time", err)
		}
		ackReplay, err := reopened.AcknowledgeConnectionDeletionSCIM(ctx, human.auth, scope, ackKey)
		if err != nil || ackReplay.CommandID != ack.CommandID || ackReplay.HoldRevision != ack.HoldRevision ||
			ackReplay.Acknowledgement.Record() != ack.Acknowledgement.Record() {
			t.Fatal("terminal state destroyed the original independently signed SCIM consumer replay", err)
		}
		if !bytes.Equal(replayOriginal(), originalAdmission) {
			t.Fatal("terminal settlement changed the exact original pending browser admission replay")
		}
		assertReferenceSCIMFinalizationTerminal(t, ctx, source, scope, terminal)
		assertReferenceSCIMFinalizationEffects(t, ctx, source, scope.Inventory, 1)
		if referenceSCIMFinalizationRetainedState(t, ctx, source, scope.Inventory) != preserved {
			t.Fatal("terminal settlement or exact retry changed retained identities, resources, siblings or independent proofs")
		}
	}
	if out, err := owner.SettleConnectionDeletion(ctx, human.auth, scope,
		referenceSCIMFinalizationKey(t, "must-not-create-second-terminal")); err == nil || !reflect.DeepEqual(out, scimpg.ConnectionDeletionSettlementResult{}) {
		t.Fatal("a fresh key created another terminal transition")
	}
	assertReferenceSCIMFinalizationEffects(t, ctx, source, scope.Inventory, 1)
	return terminal
}

func assertReferenceSCIMFinalizationActualSSOCustody(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource,
	scope scimpg.ConnectionDeletionBulkScope,
) {
	t.Helper()
	var exact bool
	if err := source.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1
 FROM sso_providers.directory_sync_source_retirements r
 JOIN scim.connection_delete_sso_acknowledgements a USING(cascade_id,generation)
 JOIN identity.commands producer ON producer.tenant_id=r.tenant_id AND producer.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
 JOIN identity.commands receiver ON receiver.tenant_id=r.tenant_id AND receiver.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.connection_id=$4
 AND r.cascade_id=$5 AND r.generation=$6 AND r.acknowledgement=a.acknowledgement
 AND r.key_version=a.key_version AND r.occurred_at=a.occurred_at
 AND producer.state='committed' AND producer.purpose='identity.sso.directory-sync-scim-deletion-acknowledge'
 AND receiver.state='committed' AND receiver.purpose='identity.scim.connection-delete.sso-ack'
 AND producer.command_id<>receiver.command_id)`, string(scope.Connection.TenantID), string(scope.Connection.OrganizationID),
		string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID), string(scope.CascadeID), scope.Generation).
		Scan(&exact); err != nil || !exact {
		t.Fatal("terminal witness requires the original actual SSO-produced proof and its distinct native SCIM acceptance", err)
	}
}

func assertReferenceSCIMFinalizationEffects(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource,
	scope scimpg.ConnectionDeletionBulkScope, want int,
) {
	t.Helper()
	var terminal, commands, audits, events int
	if err := source.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2 AND state='deleted'),
 (SELECT count(*) FROM identity.commands c JOIN scim.connection_delete_cascades d
  ON c.command_id=decode(translate(d.terminal_command_id,'-_','+/')||'==','base64')
  WHERE d.cascade_id=$1 AND d.generation=$2 AND c.state='committed' AND c.purpose='identity.scim.connection-delete.settle'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  JOIN scim.connection_delete_cascades d ON b.command_id=decode(translate(d.terminal_command_id,'-_','+/')||'==','base64')
  WHERE d.cascade_id=$1 AND d.generation=$2 AND a.outcome=1 AND a.action='identity.scim.connection-delete.settle'),
 (SELECT count(*) FROM public.outbox_messages e JOIN scim.connection_delete_cascades d ON e.id=d.terminal_event_id
  WHERE d.cascade_id=$1 AND d.generation=$2 AND e.topic='scim_connection.deleted.v1')`,
		string(scope.CascadeID), scope.Generation).Scan(&terminal, &commands, &audits, &events); err != nil ||
		terminal != want || commands != want || audits != want || events != want {
		t.Fatal("native terminal state, journal, protected audit and canonical event did not commit exactly once", err)
	}
}

func assertReferenceSCIMFinalizationTerminal(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource,
	scope scimpg.ConnectionDeletionStandalonePreparationInventoryScope, terminal scimpg.ConnectionDeletionSettlementResult,
) {
	t.Helper()
	var exact bool
	var payload []byte
	if err := source.pool.Raw().QueryRow(ctx, `SELECT
 c.state='deleted' AND d.state='deleted' AND c.version=d.terminal_version AND c.version=$3::numeric
 AND c.command_id=d.terminal_command_id AND d.terminal_command_id=$4 AND d.terminal_event_id=$5
 AND d.terminal_at=$6 AND d.settled_hold_revision=$7 AND c.credential_digest IS NULL,
 e.payload FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN public.outbox_messages e ON e.id=d.terminal_event_id AND e.topic='scim_connection.deleted.v1'
 WHERE d.cascade_id=$1 AND d.generation=$2::numeric`, string(scope.Inventory.CascadeID), scope.Inventory.Generation,
		strconv.FormatUint(terminal.Version, 10), string(terminal.CommandID), terminal.EventID, terminal.SettledAt, scope.HoldRevision).
		Scan(&exact, &payload); err != nil || !exact {
		t.Fatal("terminal connection, cascade and event did not preserve the exact native settlement custody", err)
	}
	var event struct {
		ID            string `json:"id"`
		CommandID     string `json:"command_id"`
		EventType     string `json:"event_type"`
		SubjectType   string `json:"subject_type"`
		SubjectID     string `json:"subject_id"`
		BeforeVersion string `json:"before_version"`
		AfterVersion  string `json:"after_version"`
		CascadeID     string `json:"cascade_id"`
		Generation    string `json:"cascade_generation"`
	}
	if json.Unmarshal(payload, &event) != nil || event.ID != terminal.EventID || event.CommandID != string(terminal.CommandID) ||
		event.EventType != "scim_connection.deleted.v1" || event.SubjectType != "scim_connection" ||
		event.SubjectID != string(scope.Inventory.Connection.ProviderConnectionID) ||
		event.BeforeVersion != strconv.FormatUint(scope.Inventory.AggregateVersion, 10) ||
		event.AfterVersion != strconv.FormatUint(terminal.Version, 10) || event.CascadeID != string(scope.Inventory.CascadeID) ||
		event.Generation != strconv.FormatUint(scope.Inventory.Generation, 10) {
		t.Fatal("terminal lifecycle event lost the exact original cascade, source or version transition")
	}
}
