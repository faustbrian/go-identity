package postgres

import (
	"context"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func sessionIssuancePositionFixture(t *testing.T) (Work, identity.Command) {
	t.Helper()
	coordinator, command, plan := featurePlanFixture(t)
	coordinator.trackLifecyclePositions = true
	spec, _ := command.Feature()
	owner := &scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}
	plan.Feature.Contributor = owner.Descriptor()
	frozen := &admittedKernelPlan{binding: spec.Binding, feature: plan.Feature, lifecycle: plan.Lifecycle, fingerprint: [32]byte{7}}
	reservation := &reservationState{plan: frozen, journal: journalReservation{generation: 3}}
	w := Work{state: &workState{
		ctx: t.Context(), binding: spec.Binding, generation: 3,
		feature: plan.Feature, lifecycle: &workLifecycle{plan: *plan.Lifecycle},
		featureInvocation: owner, featureApplying: true, featureApplyCommand: &command,
		execution: &domainExecution{coordinator: coordinator, reservation: reservation},
	}}
	return w, command
}

func TestStageSessionIssuanceSubjectPreservesExactSelectedUser(t *testing.T) {
	for _, subject := range []identity.UserID{
		"01ARZ3NDEKTSV4RRFFQ69G5FAV",
		"imported:User-ä",
		identity.UserID(strings.Repeat("u", 128)),
	} {
		t.Run(string(subject), func(t *testing.T) {
			w, command := sessionIssuancePositionFixture(t)
			binding, lifecycle := w.state.binding, w.state.lifecycle.plan
			if err := w.StageSessionIssuanceSubject(t.Context(), binding, binding.TenantID, subject); err != nil {
				t.Fatal("selected session user denied", err)
			}
			if w.state.issuedSessionPositionSubject != subject || w.state.failed != nil {
				t.Fatal("exact selected session user was not retained")
			}
			if w.state.binding != binding || w.state.lifecycle.plan != lifecycle || w.state.lifecycle.record != nil || *w.state.featureApplyCommand != command {
				t.Fatal("position subject changed the original command or lifecycle projection")
			}
		})
	}
}

func TestStageSessionIssuanceSubjectRejectsDuplicateAndPoisonsOriginalWork(t *testing.T) {
	for _, repeatedSubject := range []identity.UserID{"selected-user", "different-user"} {
		t.Run(string(repeatedSubject), func(t *testing.T) {
			w, _ := sessionIssuancePositionFixture(t)
			binding := w.state.binding
			if err := w.StageSessionIssuanceSubject(t.Context(), binding, binding.TenantID, "selected-user"); err != nil {
				t.Fatal(err)
			}
			alias := w
			if err := alias.StageSessionIssuanceSubject(t.Context(), binding, binding.TenantID, repeatedSubject); err == nil {
				t.Fatal("duplicate session issuance subject accepted")
			}
			if w.state.issuedSessionPositionSubject != "selected-user" || w.state.failed == nil || w.usable() == nil {
				t.Fatal("duplicate replaced the selected user or left original Work usable")
			}
		})
	}
}

func TestStageSessionIssuanceSubjectRejectsInvalidScopeAndPoisonsOriginalWork(t *testing.T) {
	for _, mode := range []string{
		"foreign-command", "foreign-actor", "foreign-binding-tenant", "foreign-tenant", "foreign-frozen-binding",
		"no-lifecycle", "no-original-command", "admission-only", "commit-only", "mixed-phase", "returned",
		"nil-context", "cancelled-context", "no-coordinator",
	} {
		t.Run(mode, func(t *testing.T) {
			w, command := sessionIssuancePositionFixture(t)
			binding, tenant, ctx := w.state.binding, w.state.binding.TenantID, context.Context(t.Context())
			switch mode {
			case "foreign-command":
				binding.CommandID = "AAAAAAAAAAAAAAAAAAAACA"
			case "foreign-actor":
				binding.ActorID = "foreign-actor"
			case "foreign-binding-tenant":
				binding.TenantID, tenant = "foreign-tenant", "foreign-tenant"
			case "foreign-tenant":
				tenant = "foreign-tenant"
			case "foreign-frozen-binding":
				w.state.execution.reservation.plan.binding.ActorID = "foreign-actor"
			case "no-lifecycle":
				w.state.lifecycle = nil
			case "no-original-command":
				w.state.featureApplyCommand = nil
			case "admission-only":
				w.state.featureApplying = false
			case "commit-only":
				w.state.featureApplying = false
				w.state.featureCommitting, w.state.featureCommitCommand = true, &command
			case "mixed-phase":
				w.state.featureCommitting, w.state.featureCommitCommand = true, &command
			case "returned":
				w.state.featureInvocation = nil
			case "nil-context":
				ctx = nil
			case "cancelled-context":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "no-coordinator":
				w.state.execution.coordinator = nil
			}
			alias := w
			if err := alias.StageSessionIssuanceSubject(ctx, binding, tenant, "selected-user"); err == nil {
				t.Fatal("invalid session issuance scope accepted")
			}
			if w.state.issuedSessionPositionSubject != "" || w.state.failed == nil || w.usable() == nil {
				t.Fatal("invalid session issuance scope retained a subject or left original Work usable")
			}
		})
	}
}

func TestStageSessionIssuanceSubjectRejectsInvalidCanonicalSubject(t *testing.T) {
	for _, subject := range []identity.UserID{"", " leading", "trailing ", "line\nbreak", "control\x7f", identity.UserID("invalid\xff"), identity.UserID(strings.Repeat("u", 129))} {
		w, _ := sessionIssuancePositionFixture(t)
		binding := w.state.binding
		if err := w.StageSessionIssuanceSubject(t.Context(), binding, binding.TenantID, subject); err == nil {
			t.Fatal("invalid selected session user accepted")
		}
		if w.state.issuedSessionPositionSubject != "" || w.state.failed == nil || w.usable() == nil {
			t.Fatal("invalid selected session user retained or failed to poison Work")
		}
	}
}

func TestStageSessionIssuanceSubjectCannotReviveFailedWork(t *testing.T) {
	w, _ := sessionIssuancePositionFixture(t)
	priorFailure := identity.ForbiddenError{}
	w.state.failed = priorFailure
	binding := w.state.binding
	if err := w.StageSessionIssuanceSubject(t.Context(), binding, binding.TenantID, "selected-user"); err != priorFailure {
		t.Fatal("prior Work failure replaced", err)
	}
	if w.state.issuedSessionPositionSubject != "" || w.state.failed != priorFailure {
		t.Fatal("failed Work acquired an issuance subject")
	}
}

func TestStageSessionIssuanceSubjectTrackingOffAddsNoGuards(t *testing.T) {
	w, _ := sessionIssuancePositionFixture(t)
	w.state.execution.coordinator.trackLifecyclePositions = false
	w.state.featureApplying, w.state.featureInvocation = false, nil
	w.state.featureApplyCommand, w.state.lifecycle = nil, nil
	if err := w.StageSessionIssuanceSubject(nil, identity.CommandBinding{}, "", " invalid subject "); err != nil {
		t.Fatal("tracking-disabled Work acquired issuance guards", err)
	}
	if w.state.issuedSessionPositionSubject != "" || w.state.failed != nil {
		t.Fatal("tracking-disabled call changed Work")
	}
}
