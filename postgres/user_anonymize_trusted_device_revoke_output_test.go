package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeTrustedDeviceRevokeOutputRequiresBoundedOriginal(t *testing.T) {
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
			got, err := StageUserAnonymizeTrustedDeviceRevokeOutputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeTrustedDeviceRevokeOutputSelection{})
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "user_anonymize_trusted_device_revoke_output" || got != (UserAnonymizeTrustedDeviceRevokeOutputResult{}) {
				t.Fatal("an unbounded or ambiguous request accessed borrowed storage", err)
			}
		})
	}
	cancel()
	got, err := StageUserAnonymizeTrustedDeviceRevokeOutputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeTrustedDeviceRevokeOutputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeTrustedDeviceRevokeOutputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

func trustedDeviceRevokeOutputObservation(t *testing.T, tenant identity.TenantID, user identity.UserID) (UserAnonymizeCascadeScope, identity.CommandID, commandObservation) {
	t.Helper()
	spec := featureCodecSpec()
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	b := &spec.Binding
	if tenant != "" {
		b.TenantID = tenant
	}
	if user != "" {
		b.UserID = user
	}
	b.OperationID, b.SchemaID, b.RecordID = spec.Operation.OperationID, spec.Operation.SchemaID, string(b.UserID)
	b.ActorID, b.CorrelationID = identity.ActorID(b.UserID), string(b.CommandID)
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
	plan.Lifecycle = &LifecyclePlan{EventType: "trusted_device.revoked.v1", BeforeVersion: 0, AfterVersion: 1}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	encoded, err := encodeFeaturePlan(*b, fp, plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(claim, identity.CommandResult{Binding: *b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "revoke-output-test-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 0, AfterVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0).UTC()
	return UserAnonymizeCascadeScope{TenantID: b.TenantID, UserID: b.UserID}, b.CommandID, commandObservation{
		tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fp[:], fingerprintKeyVersion: 1,
		state: new("committed"), class: new("committed"), until: new(now), now: now, resultVersion: new(int32(1)), result: result,
		plan: encoded, declaration: encoded, preparationProfile: new(int16(4)),
	}
}

func TestUserAnonymizeTrustedDeviceRevokeOutputRejectsUnprovedOrigin(t *testing.T) {
	scope, original, observed := trustedDeviceRevokeOutputObservation(t, "", "")
	if err := validateTrustedDeviceRevokeOutputOrigin(scope, original, 1, "1", true, observed); err != nil {
		t.Fatal("original committed first revoke was rejected", err)
	}
	for _, test := range []struct {
		name     string
		scope    UserAnonymizeCascadeScope
		count    int64
		after    string
		proof    bool
		observed commandObservation
	}{
		{"foreign subject", UserAnonymizeCascadeScope{TenantID: scope.TenantID, UserID: "another-user"}, 1, "1", true, observed},
		{"no native proof", scope, 1, "1", false, observed},
		{"no committed tombstones", scope, 0, "1", true, observed},
		{"over native cap", scope, 101, "1", true, observed},
		{"later revocation authority", scope, 1, "2", true, observed},
		{"pending", scope, 1, "1", true, func() commandObservation { o := observed; o.state = new("pending"); return o }()},
		{"missing declaration", scope, 1, "1", true, func() commandObservation { o := observed; o.declaration = nil; return o }()},
		{"missing receipt", scope, 1, "1", true, func() commandObservation { o := observed; o.result = nil; return o }()},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateTrustedDeviceRevokeOutputOrigin(test.scope, original, test.count, test.after, test.proof, test.observed)
			if _, ok := errors.AsType[identity.ConflictError](err); !ok {
				t.Fatal("ambiguous original custody was not rejected", err)
			}
		})
	}
}
