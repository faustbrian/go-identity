package postgres

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func totpAbortedEnrollmentObservation(t *testing.T, method string) (*Coordinator, identity.Command, commandObservation) {
	return totpAbortedEnrollmentObservationFor(t, method, UserAnonymizeCascadeScope{}, "")
}

func totpAbortedEnrollmentObservationFor(t *testing.T, method string, scope UserAnonymizeCascadeScope, original identity.CommandID) (*Coordinator, identity.Command, commandObservation) {
	t.Helper()
	spec := featureCodecSpec()
	spec.Operation = totpEnrollmentOutputOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.ActorID = identity.ActorID(spec.Binding.UserID)
	if scope.TenantID != "" {
		spec.Binding.TenantID, spec.Binding.UserID, spec.Binding.ActorID = scope.TenantID, scope.UserID, identity.ActorID(scope.UserID)
	}
	if original != "" {
		spec.Binding.CommandID = original
	}
	spec.Fields = []identity.FeatureField{{Name: "factor.method", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: method}}}
	command := featureCodecCommand(t, spec)
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fp := claimFingerprint([32]byte{1}, q.canonical)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "factor"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	declaration, err := encodeFeaturePlan(spec.Binding, fp, plan)
	if err != nil {
		t.Fatal(err)
	}
	result := featureOutcome(spec.Binding, &spec.Operation, identity.CommitOutcomeNotCommitted, 0)
	wire, err := encodeJournalResultFailure(q, result, 0, "denied")
	if err != nil {
		t.Fatal(err)
	}
	state, class, profile, version := "aborted", "denied", int16(4), int32(1)
	now := time.Now().UTC().Truncate(time.Microsecond)
	return &Coordinator{keys: claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}}, command,
		commandObservation{tenant: string(spec.Binding.TenantID), purpose: spec.Operation.OperationID,
			scope: q.safeFields, fingerprint: fp[:], fingerprintKeyVersion: 1, state: &state, class: &class,
			until: &now, now: now, resultVersion: &version, result: wire,
			plan: declaration, declaration: declaration, preparationProfile: &profile}
}

func TestTOTPAbortedEnrollmentOutputValidatesExactNegativeReceipt(t *testing.T) {
	c, original, observed := totpAbortedEnrollmentObservation(t, "totp")
	spec, _ := original.Feature()
	scope := UserAnonymizeCascadeScope{TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID}
	if binding, err := c.validateTOTPAbortedEnrollmentOutput(scope, spec.Binding.CommandID, observed); err != nil || binding != spec.Binding {
		t.Fatal("exact native denied original rejected", err)
	}
	for _, variant := range []string{"pending", "committed", "dependency-failure", "unattached", "different-declaration", "retired", "fingerprint", "unretained-key", "receipt", "profile", "other-user"} {
		t.Run(variant, func(t *testing.T) {
			c, _, o := totpAbortedEnrollmentObservation(t, "totp")
			candidateScope := scope
			switch variant {
			case "pending", "committed":
				o.state = &variant
			case "dependency-failure":
				o.class = &variant
			case "unattached":
				o.plan = nil
			case "different-declaration":
				o.declaration = []byte{0xa0}
			case "retired":
				o.retired = true
			case "fingerprint":
				o.fingerprint = make([]byte, 32)
			case "unretained-key":
				o.fingerprintKeyVersion = 2
			case "receipt":
				o.result = []byte{0xa0}
			case "profile":
				profile := int16(2)
				o.preparationProfile = &profile
			case "other-user":
				candidateScope.UserID = "other"
			}
			if _, err := c.validateTOTPAbortedEnrollmentOutput(candidateScope, spec.Binding.CommandID, o); err == nil {
				t.Fatal("unproved original acquired erasure authority")
			}
		})
	}
}

func TestTOTPAbortedEnrollmentOutputNeedsFiniteContext(t *testing.T) {
	c, original, _ := totpAbortedEnrollmentObservation(t, "totp")
	spec, _ := original.Feature()
	for _, ctx := range []context.Context{nil, context.Background()} {
		got, err := c.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx, nil, UserAnonymizeCascadeScope{}, spec.Binding.CommandID, UserAnonymizeTOTPEnrollmentOutputSelection{}, nil)
		if got != 0 || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("unbounded staging acquired custody", got, err)
		}
	}
}

type totpAbortedEnrollmentOwner struct {
	requestPreparationParticipant
	expected RequestKeyPreparationBinding
	original identity.CommandBinding
	matched  bool
	calls    int
	mode     string
}

func (*totpAbortedEnrollmentOwner) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func (*totpAbortedEnrollmentOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{totpEnrollmentOutputOperation()}
}

func (o *totpAbortedEnrollmentOwner) MatchTOTPEnrollmentCustody(_ context.Context, b RequestKeyPreparationBinding, input []byte, original identity.CommandBinding) (bool, error) {
	o.calls++
	if o.mode == "panic" {
		panic("private codec diagnostic")
	}
	if o.mode == "error" || b != o.expected || original != o.original || !bytes.Equal(input, []byte("opaque original native TOTP input")) {
		return false, errors.New("private codec diagnostic")
	}
	return o.matched, nil
}

func totpAbortedEnrollmentMapping(t *testing.T, binding identity.CommandBinding) (*Coordinator, *totpAbortedEnrollmentOwner, []any) {
	t.Helper()
	c, _, _, _ := historicalPhoneObservationFixture(t)
	owner := &totpAbortedEnrollmentOwner{original: binding, matched: true}
	var err error
	c.registry, err = NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	scope := RequestKeyScope{TenantID: binding.TenantID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, Method: "POST", RouteID: binding.OperationID}
	digest, safe, err := requestIntentFingerprint(scope, nil, 7, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	feature := FeatureRegistration{Contributor: owner.Descriptor(), Operation: totpEnrollmentOutputOperation()}
	prepared, namespace := requestPreparationIdentity(feature), c.requestNamespaceIdentity()
	owner.expected = RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: scope,
		Admission: RequestKeyAdmission{CommandID: binding.CommandID, FingerprintKeyVersion: 1}, Feature: feature, PolicyVersion: 7, IntentDigest: digest}
	return c, owner, []any{string(binding.ActorID), safe, digest[:], int64(1), prepared[:], namespace[:], []byte("opaque original native TOTP input"), true, false}
}

func TestTOTPAbortedEnrollmentOutputMappingAndMatcherFailClosed(t *testing.T) {
	_, original, _ := totpAbortedEnrollmentObservation(t, "totp")
	spec, _ := original.Feature()
	for _, variant := range []string{"exact", "namespace", "preparation", "key", "scope", "foreign-owner", "different-method", "error", "panic"} {
		t.Run(variant, func(t *testing.T) {
			c, owner, row := totpAbortedEnrollmentMapping(t, spec.Binding)
			selected := RequestKeyPreparationContributor(owner)
			switch variant {
			case "namespace":
				row[5] = make([]byte, 32)
			case "preparation":
				row[4] = make([]byte, 32)
			case "key":
				row[3] = int64(2)
			case "scope":
				row[1] = []byte{0xa0}
			case "foreign-owner":
				selected = &totpAbortedEnrollmentOwner{}
			case "different-method":
				owner.matched = false
			case "error", "panic":
				owner.mode = variant
			}
			binding, err := c.totpAbortedEnrollmentInputBinding(spec.Binding.TenantID, spec.Binding.CommandID, selected,
				row[0].(string), row[1].([]byte), row[2].([]byte), row[3].(int64), row[4].([]byte), row[5].([]byte))
			if err == nil {
				err = matchTOTPAbortedEnrollmentCustody(t.Context(), owner, binding, row[6].([]byte), spec.Binding)
			}
			if (err == nil) != (variant == "exact") || err != nil && strings.Contains(err.Error(), "private") {
				t.Fatal("mapping/method uncertainty acquired custody or disclosed diagnostic", err)
			}
		})
	}
}

func TestTOTPAbortedEnrollmentOutputMigrationAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeTOTPAbortedEnrollmentOutputMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid allocation returned history")
		}
	}
	source := UserAnonymizeTOTPAbortedEnrollmentOutputMigrationSource{Version: 4, ValidationVersion: 5}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context returned history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancellation lost", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 4 || history[1].Version() != 5 {
		t.Fatal("separate expansion and validation missing", err)
	}
	for _, step := range history {
		if step.DownSQL() != "" {
			t.Fatal("irreversible disposition gained destructive down history")
		}
	}
}
