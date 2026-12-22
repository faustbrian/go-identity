package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func oneTapRetirementWork(t *testing.T) (Work, *oneTapRetirementScopeOwner, identity.Command) {
	t.Helper()
	b := oneTapRetirementBinding()
	command, err := NewOneTapOriginRetirementCommand(b, oneTapRetirementSource())
	if err != nil {
		t.Fatal(err)
	}
	owner := &oneTapRetirementScopeOwner{scopeFeatureParticipant{operations: []identity.FeatureOperation{OneTapOriginRetirementOperation()}}}
	feature := &FeatureRegistration{Operation: OneTapOriginRetirementOperation(), Contributor: owner.Descriptor()}
	lifecycle := OneTapOriginRetirementLifecycle()
	plan := &admittedKernelPlan{binding: b, fingerprint: [32]byte{7}, feature: feature, lifecycle: &lifecycle, subjectType: "onetap_origin_retirement",
		audits: []AuditPlan{{EventType: "identity.oauth.onetap_origin.retire", Required: true, RetentionClass: "protected"}}}
	w := Work{state: &workState{ctx: t.Context(), binding: b, generation: 3, feature: feature, lifecycle: &workLifecycle{plan: lifecycle},
		featureInvocation: owner, featureApplying: true, featureApplyCommand: &command,
		execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 3}}}}}
	return w, owner, command
}

func TestOneTapOriginAlreadySettledRetainsExactNoChangeTerminal(t *testing.T) {
	w, owner, command := oneTapRetirementWork(t)
	var conflict identity.ConflictError
	err := w.MarkOneTapOriginAlreadySettled(t.Context(), owner, command)
	if !errors.As(err, &conflict) || w.state.featureFailure != FeatureFailureOneTapOriginAlreadySettled || w.state.sqlStarted {
		t.Fatal("exact native Apply did not stage only the closed no-change terminal", err)
	}
	if again := w.MarkOneTapOriginAlreadySettled(t.Context(), owner, command); again == nil || w.state.featureFailure != FeatureFailureOneTapOriginAlreadySettled {
		t.Fatal("a second mark reclassified the staged terminal", again)
	}
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	result := featureOutcome(oneTapRetirementBinding(), q.feature, identity.CommitOutcomeNotCommitted, 0)
	wire, err := encodeJournalResultFailure(q, result, FeatureFailureOneTapOriginAlreadySettled, "conflict")
	if err != nil {
		t.Fatal("settled conflict was not encodable", err)
	}
	// An exact retry decodes the same journaled no-change outcome.
	for range 2 {
		got, code, err := decodeJournalResultFailure(q, wire, "conflict")
		if err != nil || got.Binding != result.Binding || got.Outcome != identity.CommitOutcomeNotCommitted || code != FeatureFailureOneTapOriginAlreadySettled {
			t.Fatal("the same original no-change result did not survive replay", err)
		}
		var typed TypedFeatureFailureError
		if !errors.As(featureFailureError(code), &typed) || typed.Code != FeatureFailureOneTapOriginAlreadySettled || !errors.As(featureFailureError(code), &conflict) {
			t.Fatal("replayed settled outcome lost its typed conflict")
		}
	}
	for _, badClass := range []string{"committed", "denied", "dependency-failure", ""} {
		if _, _, err := decodeJournalResultFailure(q, wire, badClass); err == nil {
			t.Fatal("settled detail escaped the no-change conflict class", badClass)
		}
	}
}

func TestOneTapOriginAlreadySettledIsClosedToOtherOperations(t *testing.T) {
	otherQ, otherResult := featureFailureResult(t)
	if _, err := encodeJournalResultFailure(otherQ, otherResult, FeatureFailureOneTapOriginAlreadySettled, "conflict"); err == nil {
		t.Fatal("another feature encoded the One Tap settled detail")
	}
	for _, op := range []identity.FeatureOperation{OAuthProxyOriginRetirementOperation(), OneTapStartOperation(), SCIMBulkInvalidChildOperation()} {
		if featureFailureCodeAllowed(op, FeatureFailureOneTapOriginAlreadySettled) {
			t.Fatal("foreign operation admitted the One Tap settled code", op.OperationID)
		}
	}
	if featureFailureCodeAllowed(OneTapOriginRetirementOperation(), FeatureFailureOAuthProxyAlreadyRetired) {
		t.Fatal("One Tap retirement admitted the proxy code")
	}
	proxy, proxyOwner, proxyCommand := proxyRetirementWork(t, OAuthProxyRetireProduction)
	if err := proxy.MarkOneTapOriginAlreadySettled(t.Context(), proxyOwner, proxyCommand); err == nil || proxy.state.featureFailure != 0 {
		t.Fatal("proxy retirement Work staged the One Tap settled terminal", err)
	}
}

func TestOneTapOriginAlreadySettledCannotComeFromForeignWork(t *testing.T) {
	w, owner, command := oneTapRetirementWork(t)
	w.state.featureApplying = false
	if err := w.MarkOneTapOriginAlreadySettled(t.Context(), owner, command); err == nil || w.state.featureFailure != 0 {
		t.Fatal("a returned invocation staged a new terminal result", err)
	}
	w, _, command = oneTapRetirementWork(t)
	foreign := &oneTapRetirementScopeOwner{scopeFeatureParticipant{operations: []identity.FeatureOperation{OneTapOriginRetirementOperation()}}}
	if err := w.MarkOneTapOriginAlreadySettled(t.Context(), foreign, command); err == nil || w.state.featureFailure != 0 {
		t.Fatal("a foreign owner staged the settled terminal", err)
	}
	if err := (Work{}).MarkOneTapOriginAlreadySettled(t.Context(), nil, command); err == nil {
		t.Fatal("structural Work staged the settled terminal")
	}
}
