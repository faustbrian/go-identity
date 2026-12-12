//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

type referenceSCIMBulkPreparations struct {
	policy       scimpg.ManagedGroupBulkPolicy
	requests     [2]scim.BulkRequest
	wire         [2][]byte
	parent       [2]identity.CommandID
	preparations [2][]byte
	groupIDs     [2]string
	groups       [2]scim.Response
	actor        identity.ActorID
	maximum      time.Duration
	admissions   int
}

func (b *referenceSCIMBulkPreparations) admit(t *testing.T) scim.ProtocolAdmission {
	t.Helper()
	return func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		b.admissions++
		deadline, bounded := ctx.Deadline()
		if ctx.Err() != nil || !bounded || !deadline.After(time.Now()) || time.Until(deadline) > b.maximum ||
			client.ID != b.actor || client.TenantID != otpTenant {
			t.Error("managed Group admission lost its bounded configured machine actor or tenant")
			return scim.NewError(http.StatusServiceUnavailable, "")
		}
		return nil
	}
}

func prepareReferenceSCIMBulkPreparations(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource, connections [2]scimhttp.ManagedConnectionView, bearers [2]string) *referenceSCIMBulkPreparations {
	t.Helper()
	if c.SCIMDeletionHistory == 0 {
		installReferenceSCIMManagedBulkPreparationMigrations(t, ctx, c, source)
	}
	profile := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
	native := referenceManagedUsersNative(t, c, source, profile)
	b := &referenceSCIMBulkPreparations{
		policy: scimpg.ManagedGroupBulkPolicy{MaximumMembers: 8, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()},
		actor:  profile.Provisioning.ActorID, maximum: profile.MaximumDuration,
	}
	for index, connection := range connections {
		if connection.TenantID != otpTenant || connection.Version != 1 || bearers[index] == "" {
			t.Fatal("Bulk preparation must use the original live TLS-issued managed connection")
		}
		label := "target"
		if index == 1 {
			label = "sibling"
		}
		credential := authentication.NewBearerCredential(bearers[index])
		beforeCalls := b.admissions
		seed, err := native.ExecuteManagedAdmittedGroupCreate(ctx, otpTenant, scim.Request{
			Operation: scim.GroupCreate, Credential: credential, IdempotencyKey: "reference-bulk-preparation-seed-" + label,
			ContentType: "application/scim+json",
			Body:        []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Before managed Bulk disposition"}`),
		}, b.policy.MaximumMembers, b.admit(t))
		var group struct{ ID string }
		if err != nil || seed.Status != http.StatusCreated || seed.ETag == "" || json.Unmarshal(seed.Body, &group) != nil || group.ID == "" || b.admissions != beforeCalls+1 {
			t.Fatal("create the actual managed Group through its public admitted owner", err)
		}
		body, err := json.Marshal(map[string]any{
			"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
			"Operations": []map[string]any{{"method": "PATCH", "path": "/Groups/" + group.ID, "version": seed.ETag,
				"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Changed by original managed Bulk"}]}`)}},
		})
		if err != nil {
			t.Fatal("encode the genuine conditional Group Bulk mutation", err)
		}
		key, err := identity.NewIdempotencyKey([]byte("reference-bulk-preparation-original-" + label))
		if err != nil {
			t.Fatal(err)
		}
		b.requests[index] = scim.BulkRequest{Credential: credential, Body: body, IdempotencyKey: &key}
		b.wire[index], err = native.ExecuteManagedGroupBulkProtocol(ctx, otpTenant, b.requests[index], b.policy, b.admit(t))
		if err != nil || b.admissions != beforeCalls+2 {
			t.Fatal("commit the genuine managed Group Bulk through current explicit admission", err)
		}
		var response struct {
			Schemas    []string
			Operations []struct {
				Method, Status, Location string
				Version                  scim.Version
			}
		}
		if json.Unmarshal(b.wire[index], &response) != nil || len(response.Schemas) != 1 ||
			response.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:BulkResponse" || len(response.Operations) != 1 {
			t.Fatal("managed Bulk must return its one real terminal child")
		}
		result := response.Operations[0]
		if result.Method != "PATCH" || result.Status != "200" || result.Version == "" || result.Version == seed.ETag ||
			result.Location != profile.Provisioning.BaseURL+"/Groups/"+group.ID {
			t.Fatal("managed Bulk lost its original Group target, conditional successor or terminal result")
		}
		var children, ordinal, code, component, order, dependencies, parents int
		var status, resource, version string
		var cyclic bool
		if err := source.pool.Raw().QueryRow(ctx, `SELECT p.parent_id,p.child_count,b.ordinal,b.status,b.result_code,
 b.result_resource_id,b.result_version,b.component_id,b.component_order,b.cyclic,cardinality(b.dependency_ids),b.group_mutation_input,
 (SELECT count(*) FROM scim.bulk_requests s WHERE s.tenant_id=p.tenant_id AND s.connection_id=p.connection_id)
 FROM scim.bulk_requests p JOIN scim.bulk_children b USING(parent_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.connection_id=$4`,
			string(connection.TenantID), string(connection.OrganizationID), string(connection.ProviderID), string(connection.ConnectionID)).Scan(
			&b.parent[index], &children, &ordinal, &status, &code, &resource, &version, &component, &order, &cyclic, &dependencies, &b.preparations[index], &parents); err != nil ||
			parents != 1 || children != 1 || ordinal != 0 || status != "succeeded" || code != http.StatusOK || resource != group.ID || version != string(result.Version) ||
			component != 0 || order != 0 || cyclic || dependencies != 0 || len(b.preparations[index]) == 0 {
			t.Fatal("managed Bulk must retain its actual scoped terminal graph, child result and encrypted preparation", err)
		}
		if _, err := identity.ParseCommandID(string(b.parent[index])); err != nil {
			t.Fatal("managed Bulk retained an invalid native parent identity", err)
		}
		var commands, claims, audits, events int
		if err := source.pool.Raw().QueryRow(ctx, `WITH original_commands AS (
 SELECT decode(translate($1,'-_','+/')||'==','base64') AS command_id
 UNION SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.bulk_children WHERE parent_id=$1
 ) SELECT
 (SELECT count(*) FROM identity.commands c JOIN original_commands s USING(command_id) WHERE c.state='committed'),
 (SELECT count(*) FROM identity.identity_command_id_claims c JOIN original_commands s USING(command_id)),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN original_commands s USING(command_id)),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN original_commands s USING(command_id))`, string(b.parent[index])).
			Scan(&commands, &claims, &audits, &events); err != nil || commands != 2 || claims != 2 || audits != 2 || events != 2 {
			t.Fatal("original Bulk parent and child must each commit their real command, claim, protected audit and outbox", err)
		}
		b.groupIDs[index] = group.ID
		b.groups[index], err = native.ExecuteManagedAdmittedGroupRead(ctx, otpTenant,
			scim.Request{Operation: scim.GroupGet, Credential: credential, ResourceID: group.ID}, b.policy.MaximumMembers, b.admit(t))
		if err != nil || b.groups[index].Status != http.StatusOK || b.groups[index].ETag != result.Version ||
			!bytes.Contains(b.groups[index].Body, []byte(`"Changed by original managed Bulk"`)) {
			t.Fatal("ordinary managed Group read must expose the original Bulk mutation", err)
		}
	}
	if b.parent[0] == b.parent[1] || b.groupIDs[0] == b.groupIDs[1] {
		t.Fatal("target and live sibling share original Bulk or Group identity")
	}
	before := b.custody(t, ctx, source)
	for index := range b.requests {
		restarted := referenceManagedUsersNative(t, c, source, profile)
		beforeCalls := b.admissions
		replay, err := restarted.ExecuteManagedGroupBulkProtocol(ctx, otpTenant, b.requests[index], b.policy, b.admit(t))
		if err != nil || !bytes.Equal(replay, b.wire[index]) || b.admissions != beforeCalls+1 || b.custody(t, ctx, source) != before {
			t.Fatal("reconstructed managed Bulk retry changed original bytes, Group projection or native custody", err)
		}
	}
	return b
}

func (b *referenceSCIMBulkPreparations) custody(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource) string {
	t.Helper()
	var state string
	if err := source.pool.Raw().QueryRow(ctx, `WITH original_commands AS (
 SELECT decode(translate(parent_id,'-_','+/')||'==','base64') AS command_id FROM scim.bulk_requests
 UNION SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.bulk_children
 ) SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'children',(SELECT jsonb_agg(to_jsonb(b)-'group_mutation_input' ORDER BY parent_id,ordinal) FROM scim.bulk_children b),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c JOIN original_commands s USING(command_id)),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c JOIN original_commands s USING(command_id)),
 'audits',(SELECT jsonb_agg(to_jsonb(a)||jsonb_build_object('record',to_jsonb(r)) ORDER BY a.command_id,r.record_id)
  FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id JOIN original_commands s ON s.command_id=a.command_id),
 'outbox',(SELECT jsonb_agg(to_jsonb(o)||jsonb_build_object('message',to_jsonb(m)) ORDER BY o.command_id,o.effect_id)
  FROM public.identity_outbox_bindings o JOIN public.outbox_messages m ON m.id=o.effect_id JOIN original_commands s ON s.command_id=o.command_id),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,connection_id,resource_id) FROM scim.groups g))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot original Bulk graph, terminal results, command claims, protected audit, outbox and Group projections", err)
	}
	return state
}

func (b *referenceSCIMBulkPreparations) assertPreparations(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource, disposed bool) {
	t.Helper()
	for index, parent := range b.parent {
		var input []byte
		if err := source.pool.Raw().QueryRow(ctx, `SELECT group_mutation_input FROM scim.bulk_children WHERE parent_id=$1 AND ordinal=0`, string(parent)).Scan(&input); err != nil {
			t.Fatal("read the exact original managed Bulk preparation", err)
		}
		if index == 0 && disposed {
			if input != nil {
				t.Fatal("scoped disposition did not NULL the retired target's encrypted preparation")
			}
		} else if !bytes.Equal(input, b.preparations[index]) {
			t.Fatal("disposition or replay changed an untreated original preparation")
		}
	}
}

func (b *referenceSCIMBulkPreparations) dispose(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource, human organizationTestHuman, scope scimpg.ConnectionDeletionBulkScope, native *scimpg.ManagedConnectionService, hold uint64) {
	t.Helper()
	before := b.custody(t, ctx, source)
	deletionCustody := func() string {
		t.Helper()
		var state string
		if err := source.pool.Raw().QueryRow(ctx, `WITH original AS (
 SELECT * FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2
 ) SELECT jsonb_build_object(
 'deletion',(SELECT to_jsonb(d) FROM original d),
 'hold',(SELECT jsonb_agg(to_jsonb(h) ORDER BY revision) FROM scim.connection_delete_hold_decisions h WHERE cascade_id=$1 AND generation=$2),
 'sso',(SELECT to_jsonb(s) FROM scim.connection_delete_sso_acknowledgements s WHERE cascade_id=$1 AND generation=$2),
 'bulk',(SELECT jsonb_agg(to_jsonb(b) ORDER BY revision) FROM scim.connection_delete_bulk_progress b WHERE cascade_id=$1 AND generation=$2),
 'organization',(SELECT to_jsonb(o) FROM scim.connection_delete_organization_acknowledgements o WHERE cascade_id=$1 AND generation=$2),
 'audit',(SELECT to_jsonb(a) FROM scim.connection_delete_audit_acknowledgements a WHERE cascade_id=$1 AND generation=$2),
 'command',(SELECT to_jsonb(c) FROM identity.commands c JOIN original d ON c.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')),
 'protected_audit',(SELECT jsonb_agg(to_jsonb(a)||jsonb_build_object('record',to_jsonb(r)) ORDER BY r.record_id)
  FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id
  JOIN original d ON a.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')),
 'event',(SELECT jsonb_agg(to_jsonb(o)||jsonb_build_object('message',to_jsonb(m)) ORDER BY o.effect_id)
  FROM public.identity_outbox_bindings o JOIN public.outbox_messages m ON m.id=o.effect_id
  JOIN original d ON o.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')))::text`,
			string(scope.CascadeID), scope.Generation).Scan(&state); err != nil {
			t.Fatal("snapshot the original browser deletion, operator hold and signed consumer custody", err)
		}
		return state
	}
	retainedDeletion := deletionCustody()
	b.assertPreparations(t, ctx, source, false)
	key, err := identity.NewIdempotencyKey([]byte("reference-managed-bulk-preparation-disposition"))
	if err != nil {
		t.Fatal(err)
	}
	request := scimpg.ConnectionDeletionBulkPreparationDispositionRequest{Scope: scope, HoldRevision: hold}
	wrongScope := request
	wrongScope.Scope.Generation++
	wrongKey, err := identity.NewIdempotencyKey([]byte("reference-managed-bulk-preparation-wrong-generation"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := native.DisposeConnectionDeletionBulkPreparations(ctx, human.auth, wrongScope, wrongKey); err == nil || result != (scimpg.ConnectionDeletionBulkPreparationDispositionResult{}) {
		t.Fatal("a different deletion generation disposed preparations or disclosed a receipt", err)
	}
	b.assertPreparations(t, ctx, source, false)
	result, err := native.DisposeConnectionDeletionBulkPreparations(ctx, human.auth, request, key)
	if err != nil || result.CommandID == "" || result.Revision != 1 || result.HoldRevision != hold || result.ParentID != b.parent[0] || result.Disposed != 1 || !result.Exhausted {
		t.Fatal("exact retired scope must dispose only its one terminal parent under the original clear hold", err)
	}
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
		t.Fatal("disposition returned an invalid native command receipt", err)
	}
	b.assertPreparations(t, ctx, source, true)
	assertEffects := func() {
		t.Helper()
		var commands, claims, audits, events, progress int
		if err := source.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-bulk-preparations' AND state='committed'),
 (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND r.action='identity.scim.connection-delete.dispose-bulk-preparations' AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND m.topic='scim.connection_deletion_bulk_preparations.progressed.v1'),
 (SELECT count(*) FROM scim.connection_delete_bulk_preparation_progress WHERE cascade_id=$2 AND generation=$3
  AND revision=1 AND command_id=$1 AND hold_revision=$4 AND parent_id=$5 AND disposed=1 AND exhausted)`,
			string(result.CommandID), string(scope.CascadeID), scope.Generation, hold, string(b.parent[0])).Scan(&commands, &claims, &audits, &events, &progress); err != nil ||
			commands != 1 || claims != 1 || audits != 1 || events != 1 || progress != 1 {
			t.Fatal("disposition or replay lost its single original command, claim, protected audit, outbox or exact progress receipt", err)
		}
		if b.custody(t, ctx, source) != before {
			t.Fatal("preparation disposition changed the original graph, terminal results, child effects or live Group projections")
		}
		if deletionCustody() != retainedDeletion {
			t.Fatal("preparation disposition changed the original browser deletion, clear hold or signed SSO, organization and audit custody")
		}
	}
	assertEffects()
	for range 2 {
		replay, err := native.DisposeConnectionDeletionBulkPreparations(ctx, human.auth, request, key)
		if err != nil || replay != result {
			t.Fatal("same-key disposition retry did not recover its exact original native receipt", err)
		}
		b.assertPreparations(t, ctx, source, true)
		assertEffects()
	}
	denied, err := native.WithConnectionDeletionBulkPreparationDisposition(referenceSCIMMappingFixturePolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, ctx.Err()
	}))
	if err != nil {
		t.Fatal("select current denied independent retention authority", err)
	}
	if replay, err := denied.DisposeConnectionDeletionBulkPreparations(ctx, human.auth, request, key); !errors.As(err, new(identity.ForbiddenError)) || replay != (scimpg.ConnectionDeletionBulkPreparationDispositionResult{}) {
		t.Fatal("historical disposition disclosure bypassed current independent retention authority", err)
	}
	profile := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
	restarted := referenceManagedUsersNative(t, c, source, profile)
	beforeCalls := b.admissions
	wire, err := restarted.ExecuteManagedGroupBulkProtocol(ctx, otpTenant, b.requests[0], b.policy, b.admit(t))
	var protocol *scim.Error
	if len(wire) != 0 || !errors.As(err, &protocol) || protocol.StatusCode() != http.StatusUnauthorized || b.admissions != beforeCalls {
		t.Fatal("retired target regained Bulk disclosure authority or reached admission before denial", err)
	}
	for range 2 {
		beforeCalls := b.admissions
		replay, err := restarted.ExecuteManagedGroupBulkProtocol(ctx, otpTenant, b.requests[1], b.policy, b.admit(t))
		if err != nil || !bytes.Equal(replay, b.wire[1]) || b.admissions != beforeCalls+1 {
			t.Fatal("unrelated live sibling lost its admitted original Bulk response", err)
		}
		group, err := restarted.ExecuteManagedAdmittedGroupRead(ctx, otpTenant,
			scim.Request{Operation: scim.GroupGet, Credential: b.requests[1].Credential, ResourceID: b.groupIDs[1]}, b.policy.MaximumMembers, b.admit(t))
		if err != nil || group.Status != http.StatusOK || group.ETag != b.groups[1].ETag || !bytes.Equal(group.Body, b.groups[1].Body) {
			t.Fatal("unrelated live sibling lost its usable original managed Group or repeated its mutation", err)
		}
		b.assertPreparations(t, ctx, source, true)
		assertEffects()
	}
}
