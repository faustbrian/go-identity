//go:build integration

package reference_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

type referenceSCIMMappingFixturePolicy func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (p referenceSCIMMappingFixturePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	return p(ctx, d)
}

func disposeReferenceSCIMMappingsAndExternalIDs(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource, human organizationTestHuman, scope scimpg.ConnectionDeletionBulkScope) (*scimpg.ManagedConnectionService, uint64) {
	t.Helper()
	installReferenceSCIMMappingDispositionMigrations(t, ctx, source)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(42, [32]byte{0x42, 0x28, 0x64})
	if err != nil {
		t.Fatal(err)
	}
	// This old material-only fixture keeps its isolated SSO signer seam. The
	// terminal fixture instead supplies evidence from the real SSO consumer.
	proof, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation, ConsumerID: "sso", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.TriggerEventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: time.Now().UTC().UnixMicro(),
	}, key)
	if err != nil {
		t.Fatal("sign the bounded material-only SSO producer seam", err)
	}
	return disposeReferenceSCIMMappingsAndExternalIDsWithSSOProof(t, ctx, c, source, human, scope, proof)
}

func disposeReferenceSCIMMappingsAndExternalIDsWithSSOProof(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource, human organizationTestHuman, scope scimpg.ConnectionDeletionBulkScope, proof identity.LifecycleAcknowledgementV1) (*scimpg.ManagedConnectionService, uint64) {
	t.Helper()
	if c.HTTPManagedSCIMCreate == nil || scope.Connection.TenantID != human.auth.TenantID {
		t.Fatal("disposition requires the selected managed owner and actual deletion administrator")
	}
	profile := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
	policy := func(allow func(authorization.Request) bool) authorization.Service {
		return referenceSCIMMappingFixturePolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
			if ctx.Err() != nil || d.Validate() != nil {
				return authorization.Decision{}, authorization.ErrDecisionUnavailable
			}
			request := d.Request
			outcome := authorization.Deny
			if d.PolicyRevision == authorization.Revision(profile.PolicyVersion) &&
				request.Tenant == authorization.TenantID(scope.Connection.TenantID) &&
				request.Subject.Kind == authorization.SubjectUser && request.Subject.ID == authorization.SubjectID(human.user) && allow(request) {
				outcome = authorization.Allow
			}
			return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
		})
	}
	profile.Authorization = policy(func(request authorization.Request) bool {
		if request.Action == "org:scim-write" {
			return request.Resource.Type == "organization" && request.Resource.ID == authorization.ResourceID(scope.Connection.OrganizationID)
		}
		action := strings.TrimSuffix(string(request.Action), ".recover")
		switch action {
		case "identity.scim.connection-delete.audit-ack", "identity.scim.connection-delete.sso-ack",
			"identity.scim.connection-delete.bulk-progress", "identity.scim.connection-delete.organization-ack",
			"identity.scim.connection-delete.hold-decision", "identity.scim.connection-delete.dispose-mappings",
			"identity.scim.connection-delete.dispose-external-ids", "identity.scim.connection-delete.dispose-bulk-preparations",
			"identity.scim.connection-delete.dispose-verifier":
			return request.Resource.Type == "identity.user" && request.Resource.ID == authorization.ResourceID(human.user) ||
				request.Resource.Type == "identity.request-admission" && request.Resource.ID == authorization.ResourceID(action)
		default:
			return false
		}
	})
	exactDeletionResource := func(request authorization.Request) bool {
		if request.Resource.Type != "scim_connection" || request.Resource.ID != authorization.ResourceID(scope.Connection.ProviderConnectionID) {
			return false
		}
		for name, want := range map[authorization.AttributeName]string{
			"scim.organization": string(scope.Connection.OrganizationID), "scim.provider": string(scope.Connection.ProviderID),
			"scim.cascade-id": string(scope.CascadeID), "scim.generation": strconv.FormatUint(scope.Generation, 10),
			"scim.aggregate-version": strconv.FormatUint(scope.AggregateVersion, 10), "scim.trigger-event": scope.TriggerEventID,
		} {
			got, ok := request.Resource.Attributes[name].String()
			if !ok || got != want {
				return false
			}
		}
		return true
	}
	attributeEquals := func(request authorization.Request, name authorization.AttributeName, want string) bool {
		got, ok := request.Resource.Attributes[name].String()
		return ok && got == want
	}
	native := referenceManagedUsersNative(t, c, source, profile)
	auditKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(41, [32]byte{0x41, 0x19, 0x73})
	if err != nil {
		t.Fatal(err)
	}
	native, err = native.WithConnectionDeletionAuditAcknowledgements(41, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{41: auditKey})
	if err != nil {
		t.Fatal("select the real retained-audit consumer", err)
	}
	ssoKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(42, [32]byte{0x42, 0x28, 0x64})
	if err != nil {
		t.Fatal(err)
	}
	native, err = native.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{42: ssoKey})
	if err != nil {
		t.Fatal("select independent SSO receipt verification", err)
	}
	organizationKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(43, [32]byte{0x43, 0x37, 0x55})
	if err != nil {
		t.Fatal(err)
	}
	native, err = native.WithConnectionDeletionOrganizationAcknowledgements(43, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{43: organizationKey})
	if err != nil {
		t.Fatal("select the actual local-organization preservation consumer", err)
	}
	native, err = native.WithConnectionDeletionHoldDecisions(policy(func(request authorization.Request) bool {
		return request.Action == scimpg.ConnectionDeletionPrivacyAdministrator && exactDeletionResource(request) &&
			attributeEquals(request, "scim.hold-revision", "0") && attributeEquals(request, "scim.hold-state", "clear") &&
			attributeEquals(request, "scim.hold-reason", "reference-retention-review")
	}))
	if err != nil {
		t.Fatal("select exact original-scope privacy authority", err)
	}
	native, err = native.WithConnectionDeletionMappingDisposition(policy(func(request authorization.Request) bool {
		return request.Action == scimpg.ConnectionDeletionMappingDispositionPermission && exactDeletionResource(request) &&
			attributeEquals(request, "scim.hold-revision", "1") && attributeEquals(request, "scim.material", "provisioning-mappings")
	}))
	if err != nil {
		t.Fatal("select separate original-scope mapping retention authority", err)
	}
	native, err = native.WithConnectionDeletionExternalIDDisposition(policy(func(request authorization.Request) bool {
		return request.Action == scimpg.ConnectionDeletionExternalIDDispositionPermission && exactDeletionResource(request) &&
			attributeEquals(request, "scim.hold-revision", "1") && attributeEquals(request, "scim.material", "current-external-ids")
	}))
	if err != nil {
		t.Fatal("select separate original-scope external-ID retention authority", err)
	}
	native, err = native.WithConnectionDeletionBulkPreparationDisposition(policy(func(request authorization.Request) bool {
		return request.Action == scimpg.ConnectionDeletionBulkPreparationDispositionPermission && exactDeletionResource(request) &&
			attributeEquals(request, "scim.hold-revision", "1") && attributeEquals(request, "scim.material", "bulk-mutation-preparations")
	}))
	if err != nil {
		t.Fatal("select separate original-scope Bulk preparation retention authority", err)
	}
	key := func(operation string) identity.IdempotencyKey {
		t.Helper()
		selected, err := identity.NewIdempotencyKey([]byte("reference-mapping-disposition-" + operation))
		if err != nil {
			t.Fatal(err)
		}
		return selected
	}
	audit, err := native.AcknowledgeConnectionDeletionAudit(ctx, human.auth, scimpg.ConnectionDeletionAuditScope(scope), key("audit"))
	if err != nil || audit.CommandID == "" {
		t.Fatal("acknowledge the browser deletion's actual protected audit", err)
	}
	assertReferenceSCIMMappingAcknowledgement(t, scope, "audit", auditKey, audit.Acknowledgement)

	assertReferenceSCIMMappingAcknowledgement(t, scope, "sso", ssoKey, proof)
	sso, err := native.ApplyConnectionDeletionSSOAcknowledgement(ctx, human.auth, scope, proof, key("sso"))
	if err != nil || sso.CommandID == "" || sso.Acknowledgement.Record() != proof.Record() {
		t.Fatal("accept the exact signed SSO retirement through its native receiver", err)
	}
	assertReferenceSCIMMappingAcknowledgement(t, scope, "sso", ssoKey, sso.Acknowledgement)
	progress, err := native.RunConnectionDeletionBulkProgress(ctx, human.auth, scimpg.ConnectionDeletionBulkProgressScope{Inventory: scope}, key("bulk"))
	if err != nil || progress.CommandID == "" || progress.Revision != 1 || !progress.Exhausted || progress.BlockedOn != "" {
		t.Fatal("exhaust the original connection's retained Bulk inventory through its native owner", err)
	}
	organization, err := native.AcknowledgeConnectionDeletionOrganization(ctx, human.auth, scope, key("organization"))
	if err != nil || organization.CommandID == "" {
		t.Fatal("record native local-organization preservation after SSO and Bulk", err)
	}
	assertReferenceSCIMMappingAcknowledgement(t, scope, "scim/organization", organizationKey, organization.Acknowledgement)
	clear, err := native.RecordConnectionDeletionHold(ctx, human.auth, scimpg.ConnectionDeletionHoldRequest{
		Scope: scope, State: scimpg.ConnectionDeletionHoldClear, AuthorityRef: "reference-mapping-retention", ReasonCode: "reference-retention-review",
	}, key("clear-hold"))
	if err != nil || clear.CommandID == "" || clear.Revision != 1 || clear.State != scimpg.ConnectionDeletionHoldClear {
		t.Fatal("record the separately authorized explicit clear hold", err)
	}
	disposed, err := native.DisposeConnectionDeletionMappings(ctx, human.auth, scimpg.ConnectionDeletionMappingDispositionRequest{
		Scope: scope, HoldRevision: clear.Revision,
	}, key("dispose"))
	if err != nil || disposed.HoldRevision != clear.Revision || disposed.CommandID == "" {
		t.Fatal("dispose only original retired mappings with every native prerequisite", err)
	}
	if _, err := identity.ParseCommandID(string(disposed.CommandID)); err != nil {
		t.Fatal("mapping disposition returned an invalid native command receipt", err)
	}

	usersRequest := scimpg.ConnectionDeletionExternalIDDispositionRequest{Scope: scope, HoldRevision: clear.Revision}
	usersKey := key("dispose-user-external-ids")
	users, err := native.DisposeConnectionDeletionExternalIDs(ctx, human.auth, usersRequest, usersKey)
	if err != nil || users.CommandID == "" || users.Revision != 1 || users.HoldRevision != clear.Revision ||
		users.Processed != 2 || users.Changed != 2 || users.Exhausted {
		t.Fatal("clear both HTTPS-created User projections, then advance to Groups", err)
	}
	groupsRequest := usersRequest
	groupsRequest.ExpectedRevision = users.Revision
	groups, err := native.DisposeConnectionDeletionExternalIDs(ctx, human.auth, groupsRequest, key("dispose-group-external-ids"))
	if err != nil || groups.CommandID == "" || groups.Revision != 2 || groups.HoldRevision != clear.Revision ||
		groups.Processed != 1 || groups.Changed != 0 || !groups.Exhausted {
		t.Fatal("preserve the original scoped Group without an external ID and finish the Group phase", err)
	}
	if replay, err := native.DisposeConnectionDeletionExternalIDs(ctx, human.auth, usersRequest, usersKey); err != nil || replay != users {
		t.Fatal("recover the original User page without repeating it or returning the latest cursor", err)
	}
	return native, clear.Revision
}

func assertReferenceSCIMMappingAcknowledgement(t *testing.T, scope scimpg.ConnectionDeletionBulkScope, consumer string, key identity.LifecycleAcknowledgementEvidenceKey, proof identity.LifecycleAcknowledgementV1) {
	t.Helper()
	wire, err := proof.MarshalBinary()
	if err != nil {
		t.Fatal("serialize the native signed acknowledgement", err)
	}
	parsed, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	record := proof.Record()
	if err != nil || !proof.Valid() || parsed.Record() != record || record.OccurredAtMicroseconds <= 0 || record.Digest == ([32]byte{}) {
		t.Fatal("authenticate the original acknowledgement with its dedicated consumer key", err)
	}
	want := identity.LifecycleAcknowledgementRecordV1{
		CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation, ConsumerID: consumer, ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.TriggerEventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		EvidenceKeyVersion: record.EvidenceKeyVersion, OccurredAtMicroseconds: record.OccurredAtMicroseconds, Digest: record.Digest,
	}
	if record != want {
		t.Fatal("native acknowledgement changed the original deletion scope or consumer")
	}
}

func installReferenceSCIMManagedBulkPreparationMigrations(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource) {
	t.Helper()
	if c.SCIMBulk != nil {
		t.Fatal("managed connection deletion fixture must not select the public Bulk route")
	}
	// The browser fixture owns managed connections and projections. Install the
	// published native Bulk suffix without enabling another HTTP surface.
	keyed := kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}
	requests := kernel.CanonicalRequestMigrationSource{Base: keyed, Version: 2451}
	saml := kernel.CanonicalSAMLStartRequestMigrationSource{Base: requests, Version: 2452}
	aliases := kernel.CanonicalSCIMBulkRequestMigrationSource{Base: saml, Version: 2454}
	installReferenceSCIMDispositionSuffix(t, ctx, source, aliases, requests.Version)

	groups := scimpg.GroupsMigrationSource{Base: scimpg.UsersMigrationSource{Base: scimpg.MigrationSource{Version: 1}, Version: 2}, Version: 3}
	admission := scimpg.BulkAdmissionMigrationSource{Base: groups, Version: 4}
	children := scimpg.BulkChildExecutionMigrationSource{Base: admission, Version: 5}
	mutations := scimpg.BulkGroupMutationMigrationSource{Base: children, Version: 6}
	installReferenceSCIMDispositionSuffix(t, ctx, source, mutations, admission.Version)
}

func installReferenceSCIMDispositionSuffix(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource, declaration migrations.Source, first migrations.Version) {
	t.Helper()
	history, err := declaration.Load(ctx)
	if err != nil {
		t.Fatal("load the published additive native migration", err)
	}
	for _, step := range history {
		if step.Version() < first {
			continue
		}
		connection, err := source.pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal("acquire the fixture migration connection", err)
		}
		func() {
			defer connection.Release()
			if step.TransactionMode() == migrations.TransactionModeNone {
				if _, err := connection.Exec(ctx, "SET lock_timeout='5s'"); err != nil {
					t.Fatal("bound the concurrent-index fixture migration", err)
				}
				_, applyErr := connection.Exec(ctx, step.UpSQL())
				_, resetErr := connection.Exec(context.WithoutCancel(ctx), "RESET lock_timeout")
				if applyErr != nil || resetErr != nil {
					t.Fatalf("install the published nontransactional migration %d: %v; reset: %v", step.Version(), applyErr, resetErr)
				}
				return
			}
			transaction, err := connection.Begin(ctx)
			if err != nil {
				t.Fatal("begin the additive fixture migration", err)
			}
			defer func() { _ = transaction.Rollback(context.WithoutCancel(ctx)) }()
			if _, err := transaction.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatalf("install published native migration %d: %v", step.Version(), err)
			}
			if err := transaction.Commit(ctx); err != nil {
				t.Fatal("commit the additive fixture migration", err)
			}
		}()
	}
}

func installReferenceSCIMMappingDispositionMigrations(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource) {
	t.Helper()
	install := func(declaration migrations.Source) {
		t.Helper()
		installReferenceSCIMDispositionSuffix(t, ctx, source, declaration, 0)
	}
	install(scimpg.ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 20})
	install(scimpg.ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 21})
	install(scimpg.ConnectionDeletionBulkInventoryMigrationSource{Version: 22})
	install(scimpg.ConnectionDeletionBulkProgressMigrationSource{Version: 23})
	install(scimpg.ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 24})
	install(scimpg.ConnectionDeletionHoldDecisionMigrationSource{Version: 25})
	install(scimpg.ConnectionDeletionMappingDispositionMigrationSource{Version: 26})
	install(scimpg.ConnectionDeletionExternalIDDispositionMigrationSource{Version: 27})
	install(scimpg.ConnectionDeletionBulkPreparationDispositionMigrationSource{Version: 28})
}
