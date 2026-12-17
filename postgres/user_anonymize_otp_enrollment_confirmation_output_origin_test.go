package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Kernel-only history fixture. The root's genuine Reference enrollment journey
// separately proves this matches the native service's emitted representation.
func otpEnrollmentConfirmationOutputObservation(t *testing.T) (UserAnonymizeCascadeScope, identity.CommandID, string, commandObservation) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: "confirmation-tenant", UserID: "confirmation-user"}
	spec := featureCodecSpec()
	spec.Operation = otpEnrollmentConfirmationOutputOperation()
	spec.Binding.TenantID, spec.Binding.UserID = scope.TenantID, scope.UserID
	spec.Binding.ActorKind, spec.Binding.ActorID = authorization.SubjectUser, identity.ActorID(scope.UserID)
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = spec.Operation.OperationID, spec.Operation.SchemaID, 1
	command := featureCodecCommand(t, spec)
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "factor"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: 3, AfterVersion: 4}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	declaration, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("encode original declaration", err)
	}
	_, otp := otpPlanFixture(t)
	plan.OTP = otp.OTP
	plan.Contributors = append(plan.Contributors, otpDescriptor())
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("encode final consuming plan", err)
	}
	receipt, err := encodeJournalResult(claim, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "confirmation-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 3, AfterVersion: 4}})
	if err != nil {
		t.Fatal("encode committed receipt", err)
	}
	state, class, profile, version := "committed", "committed", int16(4), int32(1)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return scope, spec.Binding.CommandID, spec.Binding.RecordID, commandObservation{tenant: string(scope.TenantID), purpose: spec.Operation.OperationID, scope: claim.safeFields, fingerprint: fingerprint[:], fingerprintKeyVersion: 1, state: &state, class: &class, preparationProfile: &profile, plan: encoded, declaration: declaration, resultVersion: &version, result: receipt, until: &now, now: now}
}

func TestUserAnonymizeOTPEnrollmentConfirmationOutputExactHistoricalOrigin(t *testing.T) {
	scope, original, factor, observed := otpEnrollmentConfirmationOutputObservation(t)
	if err := validateOTPEnrollmentConfirmationOutputOrigin(scope, original, factor, "3", "2", observed); err != nil {
		t.Fatal("exact initial activation with distinct generated plan and declaration was rejected", err)
	}
	for _, versions := range [][2]string{{"", "2"}, {"0", "2"}, {"4", "2"}, {"3", ""}, {"3", "0"}, {"18446744073709551615", "2"}} {
		if err := validateOTPEnrollmentConfirmationOutputOrigin(scope, original, factor, versions[0], versions[1], observed); err == nil {
			t.Fatal("missing or mismatched historical activation accepted")
		}
	}
}

func TestUserAnonymizeOTPEnrollmentConfirmationOutputRejectsUnprovedHistory(t *testing.T) {
	for _, mutate := range []func(*UserAnonymizeCascadeScope, *commandObservation){
		func(s *UserAnonymizeCascadeScope, _ *commandObservation) { s.UserID = "other-user" },
		func(s *UserAnonymizeCascadeScope, _ *commandObservation) { s.TenantID = "other-tenant" },
		func(_ *UserAnonymizeCascadeScope, o *commandObservation) { o.retired = true },
		func(_ *UserAnonymizeCascadeScope, o *commandObservation) { o.plan = o.declaration },
		func(_ *UserAnonymizeCascadeScope, o *commandObservation) { o.declaration = o.plan },
		func(_ *UserAnonymizeCascadeScope, o *commandObservation) { o.result = []byte{1} },
		func(_ *UserAnonymizeCascadeScope, o *commandObservation) { o.class = nil },
		func(_ *UserAnonymizeCascadeScope, o *commandObservation) { o.preparationProfile = nil },
	} {
		scope, original, factor, observed := otpEnrollmentConfirmationOutputObservation(t)
		mutate(&scope, &observed)
		if err := validateOTPEnrollmentConfirmationOutputOrigin(scope, original, factor, "3", "2", observed); err == nil {
			t.Fatal("unproved history authorized duplicate disposal")
		}
	}
}
