package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestRecoveryRegenerationOutputBindsCommittedCustody(t *testing.T) {
	spec := featureCodecSpec()
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.recovery-regenerate",
		SchemaID: "mfa-recovery-regenerate", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	b := &spec.Binding
	b.OperationID, b.SchemaID, b.RecordID = spec.Operation.OperationID, spec.Operation.SchemaID, string(b.UserID)
	b.ActorID, b.CorrelationID = identity.ActorID(b.UserID), string(b.CommandID)
	scope := UserAnonymizeCascadeScope{TenantID: b.TenantID, UserID: b.UserID}
	claim, err := prepareClaim(featureCodecCommand(t, spec), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fp := claimFingerprint([32]byte{1}, claim.canonical)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "user"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.recovery-regenerated.v1", BeforeVersion: 2, AfterVersion: 3}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	encoded, err := encodeFeaturePlan(*b, fp, plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(claim, identity.CommandResult{Binding: *b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "regeneration-test-audit",
		Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0).UTC()
	orig := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fp[:],
		fingerprintKeyVersion: 1, state: new("committed"), class: new("committed"), until: new(now), now: now,
		resultVersion: new(int32(1)), result: result, plan: encoded, declaration: encoded, preparationProfile: new(int16(4))}
	if err := validateRecoveryRegenerationOutputOrigin(scope, b.CommandID, string(b.CommandID), "3", orig); err != nil {
		t.Fatal("genuine declared committed custody was rejected", err)
	}
	for _, test := range []struct {
		name        string
		setVersion  string
		setID       string
		observation commandObservation
	}{
		{"shifted set version", "4", string(b.CommandID), orig},
		{"shifted set id", "3", "different-set", orig},
		{"missing declaration", "3", string(b.CommandID), func() commandObservation { o := orig; o.declaration = nil; return o }()},
		{"uncommitted origin", "3", string(b.CommandID), func() commandObservation { o := orig; o.state = new("pending"); return o }()},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateRecoveryRegenerationOutputOrigin(scope, b.CommandID, test.setID, test.setVersion, test.observation)
			if _, ok := errors.AsType[identity.ConflictError](err); !ok {
				t.Fatal("non-original custody was not rejected", err)
			}
		})
	}
}
