package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

type userComponentParticipant struct{ scimBulkUserFailureParticipant }

func (*userComponentParticipant) RecordSCIMBulkGroupComponentFailure(context.Context, Work, int) error {
	return nil
}

func userComponentReservation(t *testing.T, operation identity.FeatureOperation) (*reservationState, identity.Command) {
	t.Helper()
	owner := &userComponentParticipant{scimBulkUserFailureParticipant: scimBulkUserFailureParticipant{scopeFeatureParticipant: scopeFeatureParticipant{operations: []identity.FeatureOperation{operation}}}}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	child, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: child, TenantID: "tenant-a", UserID: "created-user", ActorID: "scim-service", ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, RecordID: "projection", CorrelationID: string(parent), PolicyID: "scope-policy", PolicyVersion: 1}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation})
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{1}
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := database.Connect(t.Context(), database.Config{DSN: "postgres://localhost/component_fixture", StartupPolicy: database.StartupLazy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Shutdown(context.Background()) })
	c := &Coordinator{pool: pool, registry: registry, keys: claimKeys{current: 1, retained: map[uint32][32]byte{1: key}}}
	plan := &admittedKernelPlan{registry: registry.state, binding: binding, feature: &FeatureRegistration{Operation: operation, Contributor: owner.Descriptor()}, subjectType: featureFailureSubject(operation), lifecycle: &LifecyclePlan{EventType: "identity.scim.user_created.v1", AfterVersion: 1}, audits: []AuditPlan{{EventType: scimBulkApplyChildAudit, RetentionClass: "protected"}}}
	return &reservationState{coordinator: c, plan: plan, request: claim}, command
}

func TestSCIMBulkComponentAdmitsOriginalUserCreateReservation(t *testing.T) {
	r, command := userComponentReservation(t, scimUserCreationOperation())
	if !scimBulkGroupCreateReservation(r, command) {
		t.Fatal("original protected User-create child cannot join its atomic SCIM component")
	}
}

func TestSCIMBulkComponentPreservesOriginalGroupCreateReservation(t *testing.T) {
	r, command := userComponentReservation(t, groupFailureOperation("identity.scim.group-create"))
	r.plan.lifecycle.EventType = "identity.scim.group_created.v1"
	if !scimBulkGroupCreateReservation(r, command) {
		t.Fatal("original protected Group-create component was excluded")
	}
}

func TestSCIMBulkComponentUserReservationRetainsExactAuthority(t *testing.T) {
	for name, mutate := range map[string]func(*reservationState){
		"human actor":    func(r *reservationState) { r.plan.binding.ActorKind = authorization.SubjectUser },
		"ordinary audit": func(r *reservationState) { r.plan.audits[0].EventType = "identity.scim.user-create" },
		"wrong subject":  func(r *reservationState) { r.plan.subjectType = "scim_group" },
		"wrong schema":   func(r *reservationState) { r.plan.feature.Operation.SchemaID = "other" },
		"self parent":    func(r *reservationState) { r.plan.binding.CorrelationID = string(r.plan.binding.CommandID) },
		"successor":      func(r *reservationState) { r.plan.lifecycle.BeforeVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r, command := userComponentReservation(t, scimUserCreationOperation())
			mutate(r)
			if scimBulkGroupCreateReservation(r, command) {
				t.Fatal("foreign User-create reservation gained component authority")
			}
		})
	}
}
