package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// marker gives each participant a distinct address; pointers to zero-size
// values may compare equal, which would hide the foreign-instance check.
//
//glippy:ignore unused-identifier -- the field exists only to make the struct non-zero-size.
type statusImpersonationTestParticipant struct{ marker byte }

func (*statusImpersonationTestParticipant) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/impersonation", ContractID: "identity.impersonation.status", Version: 1}
}
func (*statusImpersonationTestParticipant) ApplyStatusImpersonation(context.Context, Work) error {
	return nil
}
func (*statusImpersonationTestParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}

func TestStatusImpersonationScopeRequiresOriginalSelectedInvocation(t *testing.T) {
	p := &statusImpersonationTestParticipant{}
	var w Work
	if got, err := w.StatusImpersonationScope(context.Background(), p); err == nil || got != (StatusImpersonationScope{}) {
		t.Fatal("zero Work supplied source authority")
	}
	// An ordinary live Work with the same operation string has no selected
	// invocation or original frozen cascade. An identifier is not authority.
	w = Work{state: &workState{ctx: context.Background(), binding: identity.CommandBinding{OperationID: "identity.user.suspend"}}}
	if got, err := w.StatusImpersonationScope(context.Background(), p); err == nil || got != (StatusImpersonationScope{}) {
		t.Fatal("unselected Work supplied source authority")
	}
}

func TestStatusImpersonationMigrationIsForwardAndCancellationSafe(t *testing.T) {
	source := StatusImpersonationMigrationSource{Version: 40}
	got, err := source.Load(context.Background())
	if err != nil || len(got) != 1 || got[0].Version() != 40 || got[0].DownSQL() != "" {
		t.Fatal("selected forward checkpoint suffix missing", err)
	}
	if _, err := (StatusImpersonationMigrationSource{}).Load(context.Background()); err == nil {
		t.Fatal("zero migration allocation admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration ignored", err)
	}
}

func TestStatusImpersonationSelectionPinsExactRegisteredInstanceAndContract(t *testing.T) {
	p := &statusImpersonationTestParticipant{}
	registry, err := NewContributorRegistry([]Contributor{p})
	if err != nil {
		t.Fatal(err)
	}
	owner := func(selected StatusImpersonationContributor, contract StatusConsumerContract) *CreationUnitOfWork {
		return &CreationUnitOfWork{
			coordinator: &Coordinator{registry: registry},
			status: &statusOwnerPolicy{config: StatusUnitOfWorkConfig{
				Impersonation: selected, ConsumerContracts: map[string]StatusConsumerContract{"identity/impersonation": contract},
			}},
		}
	}
	selected := owner(p, StatusImpersonationContract())
	if err := selectStatusImpersonation(selected); err != nil || len(selected.contributors) != 1 || selected.contributors[0] != p.Descriptor() {
		t.Fatal("exact native selection not enlisted", err)
	}
	var typedNil *statusImpersonationTestParticipant
	for name, selected := range map[string]*CreationUnitOfWork{
		"foreign instance": owner(&statusImpersonationTestParticipant{}, StatusImpersonationContract()),
		"wrong contract":   owner(p, StatusConsumerContract{Version: 1, Fingerprint: [32]byte{9}}),
		"typed nil":        owner(typedNil, StatusImpersonationContract()),
	} {
		t.Run(name, func(t *testing.T) {
			if err := selectStatusImpersonation(selected); err == nil || len(selected.contributors) != 0 {
				t.Fatal("unregistered or incompatible selection accepted")
			}
		})
	}
	ordinary := owner(nil, StatusConsumerContract{})
	if err := selectStatusImpersonation(ordinary); err != nil || len(ordinary.contributors) != 0 {
		t.Fatal("default-off changed ordinary participants", err)
	}
}

func TestStatusImpersonationPlanAdmitsOnlyExactStatusRegistration(t *testing.T) {
	w, _, audit := auditFixture(t)
	binding := w.state.binding
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = "identity.user.suspend", "identity-lifecycle", 1
	audit.EventType = kernelCommandAudit(binding.OperationID)
	base := CommandPlan{
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			{Owner: "audit/postgres", ContractID: "audit.records", Version: 1},
			{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1},
		},
		Audits: []AuditPlan{audit}, Lifecycle: &LifecyclePlan{EventType: "identity.suspended.v1", BeforeVersion: 1, AfterVersion: 2},
	}
	ordinary, err := KernelPlanDigest(binding, [32]byte{1}, base)
	if err != nil {
		t.Fatal("original status plan unavailable", err)
	}
	selected := base
	selected.Contributors = append(append([]ContributorDescriptor(nil), base.Contributors...), statusImpersonationDescriptor())
	if got, err := KernelPlanDigest(binding, [32]byte{1}, selected); err != nil || got == ordinary {
		t.Fatal("selected status participant not bound in original plan", err)
	}
	encoded, err := encodeKernelPlan(binding, [32]byte{1}, selected)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := decodeKernelPlan(binding, [32]byte{1}, encoded); err != nil || len(decoded.Contributors) != 4 {
		t.Fatal("original selected plan cannot be recovered", err)
	}
	for _, operation := range []string{"identity.user.create", "identity.profile.update", "identity.impersonation.revoke"} {
		other := binding
		other.OperationID = operation
		if _, err := KernelPlanDigest(other, [32]byte{1}, selected); err == nil {
			t.Fatal("status participant admitted for another operation", operation)
		}
	}
	selected.Contributors[len(selected.Contributors)-1].Version++
	if _, err := KernelPlanDigest(binding, [32]byte{1}, selected); err == nil {
		t.Fatal("unknown native contract admitted")
	}
}

func TestStatusImpersonationCoordinatorPreparesOriginalTypedPlan(t *testing.T) {
	c, _, plan := coordinatorFixture(t)
	p := &statusImpersonationTestParticipant{}
	contributors := make([]Contributor, 0, 4)
	for _, entry := range c.registry.state.entries {
		contributors = append(contributors, entry.contributor)
	}
	contributors = append(contributors, p)
	registry, err := NewContributorRegistry(contributors)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	plan.Contributors = registry.Descriptors()
	plan.Lifecycle = &LifecyclePlan{EventType: "identity.suspended.v1", BeforeVersion: 1, AfterVersion: 2}
	plan.Audits[0].EventType = "identity.user.suspend"
	binding := codecBinding()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = "identity.user.suspend", "identity-lifecycle", 1
	command, err := identity.NewUserStatusCommand(identity.UserStatusCommand{
		Binding: binding, ExpectedVersion: 1, ExpectedAuthorityVersion: 1,
		StatusPolicyVersion: 1, TargetStatus: identity.StatusSuspended, Reason: "security",
	})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := c.PrepareCommandPlan(binding, command, plan)
	if err != nil || prepared.Digest == ([32]byte{}) {
		t.Fatal("original coordinator rejected selected typed status plan", err)
	}
	contributors[len(contributors)-1] = &registryContributor{statusImpersonationDescriptor()}
	registry, err = NewContributorRegistry(contributors)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	if _, err := c.PrepareCommandPlan(binding, command, plan); err == nil {
		t.Fatal("descriptor-only participant gained native status authority")
	}
}
