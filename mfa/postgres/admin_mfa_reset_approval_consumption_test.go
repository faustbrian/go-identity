package mfapostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// These are immutable mapping/scope fixtures, not authenticated capture or a
// successful reset. The real Work+retained-key+PostgreSQL path is separate.
func resetApprovalConsumptionFixture(t *testing.T) (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan, identity.Command, AdminMFAResetApprovalObservation) {
	t.Helper()
	original := resetApprovalOriginalFixture(t)
	binding := resetApprovalCommandFixture(original)
	binding.SchemaID, binding.SchemaVersion, binding.RecordID, binding.CorrelationID = "mfa-admin-reset", 1, string(binding.UserID), string(binding.CommandID)
	registration := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: adminMFAResetOperation()}
	s := original.intent.Spec()
	life := kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: s.ExpectedAuthorityVersion, AfterVersion: s.ExpectedAuthorityVersion + 1}
	field, err := AdminMFAResetApprovalConsumptionField(binding, original.reference, original.intent)
	if err != nil {
		t.Fatal(err)
	}
	reset, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	capture, err := adminMFAResetApprovalOriginalCaptureCommand(original)
	if err != nil {
		t.Fatal(err)
	}
	observation := AdminMFAResetApprovalObservation{state: &adminMFAResetApprovalObservationState{original: original, reset: reset, capture: capture, fingerprint: [32]byte{3}, generation: 1}}
	return binding, registration, life, reset, observation
}

func TestAdminMFAResetApprovalConsumptionReconstructsExactOriginalNativeCapture(t *testing.T) {
	_, _, _, _, observation := resetApprovalConsumptionFixture(t)
	original := observation.state.original
	spec, ok := observation.state.capture.Feature()
	if !ok {
		t.Fatal("capture command absent")
	}
	b := spec.Binding
	s := original.intent.Spec()
	if b.CommandID != original.reference.ID() || b.RecordID != string(original.reference.ID()) || b.CorrelationID != string(original.reference.ID()) ||
		b.TenantID != s.TenantID || b.UserID != s.UserID || b.ActorID != s.ApproverID || b.PolicyID != original.policyID || b.PolicyVersion != original.policyVersion || spec.Operation != adminMFAResetApprovalOperation() {
		t.Fatal("original native capture scope changed")
	}
	want, err := AdminMFAResetApprovalCaptureField(b, AdminMFAResetApprovalCaptureIntent{Intent: original.intent,
		Approver: observation.Approver(), Authorization: observation.Authorization(), ValidUntil: original.validUntil})
	if err != nil || len(spec.Fields) != 1 || !reflect.DeepEqual(spec.Fields[0], want) {
		t.Fatal("original canonical capture field changed", err)
	}
	if observation.Approver().Version != original.approverUserVersion || observation.Authorization().Version != original.approverAuthorityVersion ||
		observation.CapturedAt() != original.capturedAt || observation.ValidUntil() != original.validUntil {
		t.Fatal("captured epochs or original cutoff changed")
	}
	copy := observation.Authorization()
	copy.Version++
	if observation.Authorization().Version != original.approverAuthorityVersion {
		t.Fatal("accessor changed retained original")
	}
}

func TestAdminMFAResetApprovalConsumptionBindsExactIntentAndReference(t *testing.T) {
	b, reg, life, reset, original := resetApprovalConsumptionFixture(t)
	if err := original.validate(reset, b, reg, life); err != nil {
		t.Fatal("original structural observation denied", err)
	}
	for name, mutate := range map[string]func(*mfa.AdminMFAResetIntentSpec){
		"tenant":           func(s *mfa.AdminMFAResetIntentSpec) { s.TenantID = "other" },
		"target":           func(s *mfa.AdminMFAResetIntentSpec) { s.UserID = "other" },
		"administrator":    func(s *mfa.AdminMFAResetIntentSpec) { s.AdministratorID = "other" },
		"approver":         func(s *mfa.AdminMFAResetIntentSpec) { s.ApproverID = "other" },
		"all factor scope": func(s *mfa.AdminMFAResetIntentSpec) { s.Target = mfa.AllFactors; s.FactorID = "" },
		"factor":           func(s *mfa.AdminMFAResetIntentSpec) { s.FactorID = "AAAAAAAAAAAAAAAAAAAABg" },
		"authority":        func(s *mfa.AdminMFAResetIntentSpec) { s.ExpectedAuthorityVersion++ },
		"reason":           func(s *mfa.AdminMFAResetIntentSpec) { s.Reason = "another recovery request" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := *original.state
			spec := changed.original.intent.Spec()
			mutate(&spec)
			var err error
			changed.original.intent, err = mfa.NewAdminMFAResetIntent(spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := (AdminMFAResetApprovalObservation{state: &changed}).validate(reset, b, reg, life); err == nil {
				t.Fatal("changed reconstructed intent admitted")
			}
		})
	}
	changed := *original.state
	var err error
	changed.original.reference, err = mfa.ParseAdminMFAResetApprovalReference("AAAAAAAAAAAAAAAAAAAABg")
	if err != nil {
		t.Fatal(err)
	}
	if err := (AdminMFAResetApprovalObservation{state: &changed}).validate(reset, b, reg, life); err == nil {
		t.Fatal("another approval reference admitted")
	}
}

func TestAdminMFAResetApprovalConsumptionRejectsForeignWorkScopeAndChangedObservation(t *testing.T) {
	b, reg, life, reset, original := resetApprovalConsumptionFixture(t)
	for name, mutate := range map[string]func(*adminMFAResetApprovalObservationState){
		"approver epoch":  func(s *adminMFAResetApprovalObservationState) { s.original.approverUserVersion++ },
		"authority epoch": func(s *adminMFAResetApprovalObservationState) { s.original.approverAuthorityVersion++ },
		"namespace":       func(s *adminMFAResetApprovalObservationState) { s.original.authorityNamespace = "other" },
		"policy":          func(s *adminMFAResetApprovalObservationState) { s.original.policyVersion++ },
		"cutoff": func(s *adminMFAResetApprovalObservationState) {
			s.original.validUntil = s.original.validUntil.Add(time.Second)
		},
		"capture": func(s *adminMFAResetApprovalObservationState) { s.capture = identity.Command{} },
		"reset":   func(s *adminMFAResetApprovalObservationState) { s.reset = identity.Command{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := *original.state
			mutate(&changed)
			if err := (AdminMFAResetApprovalObservation{state: &changed}).validate(reset, b, reg, life); err == nil {
				t.Fatal("altered original observation admitted")
			}
		})
	}
	spec, _ := reset.Feature()
	reconstructed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := original.validate(reconstructed, b, reg, life); err == nil {
		t.Fatal("reconstructed reset replaced original opaque command")
	}
	otherReg := reg
	otherReg.Contributor.Owner = "identity/impersonation/postgres"
	if err := original.validate(reset, b, otherReg, life); err == nil {
		t.Fatal("foreign contributor admitted")
	}
	otherLife := life
	otherLife.EventType = "factor.disabled.v1"
	if err := original.validate(reset, b, reg, otherLife); err == nil {
		t.Fatal("foreign lifecycle admitted")
	}
	if err := (AdminMFAResetApprovalObservation{}).validate(reset, b, reg, life); err == nil {
		t.Fatal("zero observation admitted")
	}
}

func TestAdminMFAResetApprovalConsumptionFieldNeverInfersApprovalOrAllScope(t *testing.T) {
	b, _, _, _, observation := resetApprovalConsumptionFixture(t)
	o := observation.state.original
	if _, err := AdminMFAResetApprovalConsumptionField(b, mfa.AdminMFAResetApprovalReference{}, o.intent); err == nil {
		t.Fatal("missing reference accepted")
	}
	if _, err := AdminMFAResetApprovalConsumptionField(b, o.reference, mfa.AdminMFAResetIntent{}); err == nil {
		t.Fatal("missing intent accepted")
	}
	b.CommandID = o.reference.ID()
	if _, err := AdminMFAResetApprovalConsumptionField(b, o.reference, o.intent); err == nil {
		t.Fatal("capture reused as reset command")
	}
}

func TestAdminMFAResetApprovalConsumptionZeroWorkCannotObserveOrStage(t *testing.T) {
	_, _, _, reset, observation := resetApprovalConsumptionFixture(t)
	o := observation.state.original
	if _, err := ObserveAdminMFAResetApproval(context.Background(), kernel.Work{}, nil, reset, o.reference, o.intent); err == nil {
		t.Fatal("zero Work read native approval")
	}
	if err := StageAdminMFAResetApprovalConsumption(context.Background(), kernel.Work{}, nil, reset, observation); err == nil {
		t.Fatal("zero Work consumed approval")
	}
	if err := observation.requireOriginalWork(kernel.Work{}, nil); err == nil {
		t.Fatal("observation replaced actual Work generation")
	}
}

func TestAdminMFAResetApprovalObservationDoesNotExportRetainedIntent(t *testing.T) {
	_, _, _, _, observation := resetApprovalConsumptionFixture(t)
	if text := fmt.Sprintf("%+v", observation); text != "mfapostgres.AdminMFAResetApprovalObservation(redacted)" || strings.Contains(text, observation.state.original.intent.Spec().Reason) {
		t.Fatal("retained intent leaked")
	}
	if _, err := json.Marshal(observation); err == nil {
		t.Fatal("observation exported as JSON")
	}
	var zero AdminMFAResetApprovalObservation
	if zero.Approver() != (identity.User{}) || zero.Authorization() != (kernel.UserAuthorizationAdmission{}) || !zero.CapturedAt().IsZero() || !zero.ValidUntil().IsZero() {
		t.Fatal("zero observation manufactured authority metadata")
	}
}
