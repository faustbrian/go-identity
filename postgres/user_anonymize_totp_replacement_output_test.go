package postgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeTOTPReplacementOutputRequiresBoundedOriginal(t *testing.T) {
	original, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		ctx      context.Context
		original identity.CommandID
	}{
		{nil, original}, {context.WithoutCancel(t.Context()), original}, {bounded, "invalid"},
	} {
		got, err := StageUserAnonymizeTOTPReplacementOutputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeTOTPReplacementOutputSelection{})
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_totp_replacement_output" || got != (UserAnonymizeTOTPReplacementOutputResult{}) {
			t.Fatal("an unbounded or ambiguous request accessed the borrowing transaction", err)
		}
	}
	cancel()
	got, err := StageUserAnonymizeTOTPReplacementOutputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeTOTPReplacementOutputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeTOTPReplacementOutputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

func TestUserAnonymizeTOTPReplacementOutputBindsCommittedCustody(t *testing.T) {
	spec := featureCodecSpec()
	spec.Operation = totpReplacementOutputOperation()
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
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.updated.v1", BeforeVersion: 2, AfterVersion: 3}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	encoded, err := encodeFeaturePlan(*b, fp, plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(claim, identity.CommandResult{Binding: *b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "replacement-test-audit",
		Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0).UTC()
	observed := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fp[:],
		fingerprintKeyVersion: 1, state: new("committed"), class: new("committed"), until: new(now), now: now,
		resultVersion: new(int32(1)), result: result, plan: encoded, declaration: encoded, preparationProfile: new(int16(4))}
	origin := totpReplacementOutputOrigin{factor: "successor", predecessor: new("predecessor"), replacesVersion: new("3"),
		before: new("2"), after: new("3"), beforeAuthority: new("2"), afterAuthority: new("2"), action: new(int16(3)), lineage: true}
	if err := validateTOTPReplacementOutputOrigin(scope, b.CommandID, origin, observed); err != nil {
		t.Fatal("original committed replacement custody was rejected", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*totpReplacementOutputOrigin, *commandObservation)
	}{
		{"rename action", func(n *totpReplacementOutputOrigin, _ *commandObservation) { n.action = new(int16(1)) }},
		{"missing effect", func(n *totpReplacementOutputOrigin, _ *commandObservation) { n.before = nil }},
		{"missing recovery lineage", func(n *totpReplacementOutputOrigin, _ *commandObservation) { n.lineage = false }},
		{"wrong successor version", func(n *totpReplacementOutputOrigin, _ *commandObservation) { n.replacesVersion = new("4") }},
		{"self replacement", func(n *totpReplacementOutputOrigin, _ *commandObservation) { n.predecessor = new(n.factor) }},
		{"wrong receipt version", func(n *totpReplacementOutputOrigin, _ *commandObservation) { n.after = new("4") }},
		{"expanded authority", func(n *totpReplacementOutputOrigin, _ *commandObservation) { n.afterAuthority = new("3") }},
		{"zero authority", func(n *totpReplacementOutputOrigin, _ *commandObservation) {
			n.beforeAuthority, n.afterAuthority = new("0"), new("0")
		}},
		{"missing declaration", func(_ *totpReplacementOutputOrigin, o *commandObservation) { o.declaration = nil }},
		{"uncommitted origin", func(_ *totpReplacementOutputOrigin, o *commandObservation) { o.state = new("pending") }},
		{"retired claim", func(_ *totpReplacementOutputOrigin, o *commandObservation) { o.retired = true }},
		{"unprepared profile", func(_ *totpReplacementOutputOrigin, o *commandObservation) { o.preparationProfile = new(int16(2)) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			n, o := origin, observed
			test.mutate(&n, &o)
			if _, ok := errors.AsType[identity.ConflictError](validateTOTPReplacementOutputOrigin(scope, b.CommandID, n, o)); !ok {
				t.Fatal("non-original custody was not rejected")
			}
		})
	}
}

func TestUserAnonymizeTOTPReplacementOutputMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeTOTPReplacementOutputMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid migration allocation returned history")
		}
	}
	source := UserAnonymizeTOTPReplacementOutputMigrationSource{Version: 4, ValidationVersion: 5}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled migration returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 4 || history[1].Version() != 5 {
		t.Fatal("missing separate expansion and validation", err)
	}
	for _, step := range history {
		if step.DownSQL() != "" {
			t.Fatal("irreversible output disposition gained destructive down history")
		}
	}
}
