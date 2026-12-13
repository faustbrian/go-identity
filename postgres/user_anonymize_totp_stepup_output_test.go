package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeTOTPStepUpOutputRequiresBoundedOriginal(t *testing.T) {
	original, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		name     string
		ctx      context.Context
		original identity.CommandID
	}{
		{"nil context", nil, original},
		{"unbounded context", context.WithoutCancel(t.Context()), original},
		{"invalid original", bounded, "invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := StageUserAnonymizeTOTPStepUpOutputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeTOTPStepUpOutputSelection{})
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "user_anonymize_totp_stepup_output" || got != (UserAnonymizeTOTPStepUpOutputResult{}) {
				t.Fatal("an unbounded or ambiguous request accessed borrowed storage", err)
			}
		})
	}
	cancel()
	got, err := StageUserAnonymizeTOTPStepUpOutputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeTOTPStepUpOutputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeTOTPStepUpOutputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

func totpStepUpOutputObservation(t *testing.T, tenant identity.TenantID, user identity.UserID, op identity.FeatureOperation) (UserAnonymizeCascadeScope, identity.CommandID, string, commandObservation) {
	t.Helper()
	spec := featureCodecSpec()
	spec.Operation = op
	b := &spec.Binding
	if tenant != "" {
		b.TenantID = tenant
	}
	if user != "" {
		b.UserID = user
	}
	b.OperationID, b.SchemaID, b.RecordID = op.OperationID, op.SchemaID, "original-stepup-factor"
	b.ActorID, b.CorrelationID = identity.ActorID(b.UserID), string(b.CommandID)
	scope := UserAnonymizeCascadeScope{TenantID: b.TenantID, UserID: b.UserID}
	claim, err := prepareClaim(featureCodecCommand(t, spec), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fp := claimFingerprint([32]byte{1}, claim.canonical)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "factor"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: 2, AfterVersion: 3}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = op.OperationID, "protected"
	encoded, err := encodeFeaturePlan(*b, fp, plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(claim, identity.CommandResult{Binding: *b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "stepup-test-audit",
		Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 2, AfterVersion: 3}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0).UTC()
	return scope, b.CommandID, b.RecordID, commandObservation{
		tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fp[:], fingerprintKeyVersion: 1,
		state: new("committed"), class: new("committed"), until: new(now), now: now,
		resultVersion: new(int32(1)), result: result, plan: encoded, declaration: encoded, preparationProfile: new(int16(4)),
	}
}

func TestUserAnonymizeTOTPStepUpOutputValidatesTheCommittedOrigin(t *testing.T) {
	// Active step-up and other TOTP operations can share a purpose. The
	// original typed feature, not the purpose string, selects this eraser.
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.totp-verify",
		SchemaID: "mfa-totp-step-up", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	scope, original, factor, observed := totpStepUpOutputObservation(t, "", "", op)
	if err := validateTOTPStepUpOutputOrigin(scope, original, factor, observed); err != nil {
		t.Fatal("declared committed step-up with the original factor was rejected", err)
	}
	op.SchemaID = "mfa-totp-verify"
	_, _, _, adjacent := totpStepUpOutputObservation(t, "", "", op)
	for _, test := range []struct {
		name        string
		factor      string
		observation commandObservation
	}{
		{"same purpose with other typed schema", factor, adjacent},
		{"other factor", "another-factor", observed},
		{"pending preparation", factor, func() commandObservation { o := observed; o.state = new("pending"); return o }()},
		{"missing original declaration", factor, func() commandObservation { o := observed; o.declaration = nil; return o }()},
		{"missing original receipt", factor, func() commandObservation { o := observed; o.result = nil; return o }()},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateTOTPStepUpOutputOrigin(scope, original, test.factor, test.observation)
			if _, ok := errors.AsType[identity.ConflictError](err); !ok {
				t.Fatal("non-original step-up custody was not rejected", err)
			}
		})
	}
}
