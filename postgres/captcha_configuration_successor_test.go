package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Kernel-only metadata fixture. The real risk owner retains authenticated
// verifier-pair validation; no provider callback or configuration is invoked.
func configurationSuccessorPlanFixture(t *testing.T, before uint64) (*Coordinator, identity.Command, CommandPlan) {
	t.Helper()
	c, command, plan := sitePlanFixture(t, false)
	reg := CaptchaSiteConfigurationChangeRegistration()
	spec, _ := command.Feature()
	spec.Operation = reg.Operation
	spec.Binding.OperationID, spec.Binding.SchemaID = reg.Operation.OperationID, reg.Operation.SchemaID
	event := identity.LifecycleEventID("BQUFBQUFBQUFBQUFBQUFBQ")
	spec.Fields = []identity.FeatureField{
		{Name: "site.event-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(event)}},
		{Name: "site.revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: before}},
	}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	owner := &siteFeaturePlanProbe{featureRegistryContributor{descriptor: reg.Contributor, operations: []identity.FeatureOperation{reg.Operation}}}
	legacy := siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[2].descriptor}}
	registry, err := NewContributorRegistry([]Contributor{
		&siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[0].descriptor}},
		&siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[1].descriptor}},
		&configurationPlanOutbox{legacy}, owner,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	plan.Contributors, plan.Feature = registry.Descriptors(), &reg
	plan.Audits[0].EventType = reg.Operation.OperationID
	plan.Audits[0].BindingDigest = securityAuditScopeDigest(spec.Binding, &reg.Operation, "captcha_site", spec.Binding.RecordID, audit.ActorService, "identity-feature-audit-binding-v1")
	plan.Lifecycle = &LifecyclePlan{EventType: string(identity.LifecycleCaptchaConfigurationChangedV1), BeforeVersion: before, AfterVersion: before + 1, CanonicalEventID: event}
	return c, command, plan
}

func TestCaptchaConfigurationSuccessorSelectedAdmissionAndProjection(t *testing.T) {
	c, command, plan := configurationSuccessorPlanFixture(t, 2)
	spec, _ := command.Feature()
	plan.CaptchaConfigurationSuccessor = true
	prepared, err := c.PrepareCommandPlan(spec.Binding, command, plan)
	if err != nil {
		t.Fatal("selected configuration-only 2 to 3 plan rejected", err)
	}
	if !prepared.CaptchaConfigurationSuccessor || prepared.Lifecycle == nil || *prepared.Lifecycle != *plan.Lifecycle {
		t.Fatal("preparation lost the selected successor or original event")
	}
	wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, wire)
	if err != nil || !decoded.CaptchaConfigurationSuccessor || decoded.Lifecycle == nil || *decoded.Lifecycle != *plan.Lifecycle {
		t.Fatal("durable codec lost explicit successor selection", err)
	}
	if !bytes.Contains(wire, []byte("identity-captcha-configuration-successor-2-to-3-v1")) {
		t.Fatal("successor did not select its distinct durable plan profile")
	}
	if _, err := KernelPlanDigest(spec.Binding, [32]byte{1}, prepared); err == nil {
		t.Fatal("configuration successor entered unrelated kernel-only plan")
	}

	// Project exactly the original validated participant receipt. This does not
	// execute the unimplemented native successor, mutate state or publish an event.
	work := Work{state: &workState{binding: spec.Binding, feature: prepared.Feature, featureReceipt: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}, featureCommitCommand: &command}}
	at := time.Unix(100, 0).UTC()
	event, err := canonicalConfigurationLifecycle(work, *prepared.Lifecycle, at)
	if err != nil {
		t.Fatal("original successor receipt could not project canonical configuration event", err)
	}
	want := identity.LifecycleEnvelopeSpecV1{
		EventID: prepared.Lifecycle.CanonicalEventID, Schema: identity.LifecycleCaptchaConfigurationChangedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateCaptchaSiteV1, AggregateID: identity.SubjectID(spec.Binding.RecordID), AggregateVersion: 3,
		TenantID: spec.Binding.TenantID, CommandID: spec.Binding.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: spec.Binding.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: spec.Binding.ActorKind, ID: identity.SubjectID(spec.Binding.ActorID)}, CorrelationID: identity.CommandID(spec.Binding.CorrelationID),
		ConfigurationChanged: identity.LifecycleCaptchaConfigurationChangedPayloadV1{BeforeVersion: 2},
	}
	expected, err := identity.NewLifecycleEnvelopeV1(want)
	if err != nil {
		t.Fatal(err)
	}
	actualWire, actualErr := event.MarshalBinary()
	expectedWire, expectedErr := expected.MarshalBinary()
	if actualErr != nil || expectedErr != nil || !bytes.Equal(actualWire, expectedWire) {
		t.Fatal("successor projection changed original canonical identity or safe predecessor metadata", err)
	}
}

func TestCaptchaConfigurationSuccessorPreservesUnselectedLegacy(t *testing.T) {
	c, command, plan := configurationSuccessorPlanFixture(t, 1)
	spec, _ := command.Feature()
	prepared, err := c.PrepareCommandPlan(spec.Binding, command, plan)
	if err != nil || prepared.CaptchaConfigurationSuccessor {
		t.Fatal("legacy 1 to 2 configuration admission changed", err)
	}
	wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal(err)
	}
	// Captured from the pre-successor encoder at public base 24145190 with
	// this fixed synthetic scope, original event and fingerprint.
	const legacyDigest = "2b02cd55dd4b7301298f9586f150f8faa86b1f79384f40a7d2edc81f4af64e14"
	digest := sha256.Sum256(wire)
	if hex.EncodeToString(digest[:]) != legacyDigest {
		t.Fatal("legacy configuration plan bytes changed from the pre-successor encoder")
	}
	_, command, plan = configurationSuccessorPlanFixture(t, 2)
	spec, _ = command.Feature()
	if _, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan); err == nil {
		t.Fatal("unselected legacy profile admitted successor revision")
	}
	plan.CaptchaConfigurationSuccessor = true
	plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion = 1, 2
	if _, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan); err == nil {
		t.Fatal("successor selection reinterpreted legacy transition")
	}
}

func TestCaptchaConfigurationSuccessorRejectsOtherPlanShapes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*identity.CommandBinding, *CommandPlan)
	}{
		{"unselected", func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaConfigurationSuccessor = false }},
		{"next successor", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 3, 4
		}},
		{"skipped revision", func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion = 4 }},
		{"disabled operation", func(_ *identity.CommandBinding, p *CommandPlan) {
			reg := CaptchaSiteDisableRegistration()
			p.Feature = &reg
		}},
		{"secret operation", func(_ *identity.CommandBinding, p *CommandPlan) {
			reg := CaptchaSiteSecretRotateRegistration()
			p.Feature = &reg
		}},
		{"human subject", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectUser }},
		{"user target", func(b *identity.CommandBinding, _ *CommandPlan) { b.UserID = identity.UserID(b.RecordID) }},
		{"wrong resource", func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "user" }},
		{"no original event", func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.CanonicalEventID = "" }},
		{"event index", func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventIndex = 1 }},
		{"missing lifecycle", func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle = nil }},
		{"provider evidence", func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaEvidence = &CaptchaEvidencePlan{} }},
		{"delivery phase", func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = &DeliveryPlan{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, command, plan := configurationSuccessorPlanFixture(t, 2)
			spec, _ := command.Feature()
			plan.CaptchaConfigurationSuccessor = true
			tc.change(&spec.Binding, &plan)
			if _, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan); err == nil {
				t.Fatal("unsupported declaration entered selected configuration-successor profile")
			}
		})
	}
}

func TestCaptchaConfigurationSuccessorRequiresOriginalRevisionAndOutbox(t *testing.T) {
	for _, revision := range []identity.FeatureValue{
		{Kind: identity.FeatureUint64, Uint64: 1},
		{Kind: identity.FeatureUint64, Uint64: 3},
		{Kind: identity.FeatureText, Text: "2"},
		{},
	} {
		c, command, plan := configurationSuccessorPlanFixture(t, 2)
		spec, _ := command.Feature()
		if revision.Kind == 0 {
			spec.Fields = spec.Fields[:1]
		} else {
			spec.Fields[1].Value = revision
		}
		command, err := identity.NewFeatureCommand(spec)
		if err != nil {
			t.Fatal("ordinary mismatched revision fixture could not be constructed", err)
		}
		plan.CaptchaConfigurationSuccessor = true
		if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
			t.Fatal("selected successor did not retain original typed revision two")
		}
	}
	c, command, plan := configurationSuccessorPlanFixture(t, 2)
	spec, _ := command.Feature()
	plan.CaptchaConfigurationSuccessor = true
	entries := make([]Contributor, len(c.registry.state.entries))
	for i, entry := range c.registry.state.entries {
		entries[i] = entry.contributor
	}
	entries[2] = &siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[2].descriptor}}
	registry, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
		t.Fatal("successor plan admitted legacy outbox without canonical configuration capability")
	}
}

func TestCaptchaConfigurationSuccessorCodecCannotSelectLegacyOrBroaderTransitions(t *testing.T) {
	_, command, plan := configurationSuccessorPlanFixture(t, 2)
	spec, _ := command.Feature()
	plan.CaptchaConfigurationSuccessor = true
	wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal(err)
	}
	downgraded := bytes.Replace(wire, cborText(captchaConfigurationSuccessorProfile), cborText("identity-feature-plan-v2"), 1)
	if _, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, downgraded); err == nil {
		t.Fatal("successor revisions were accepted without explicit durable profile")
	}
	_, command, legacy := configurationSuccessorPlanFixture(t, 1)
	spec, _ = command.Feature()
	legacyWire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, legacy)
	if err != nil {
		t.Fatal(err)
	}
	selectedLegacy := bytes.Replace(legacyWire, cborText("identity-feature-plan-v2"), cborText(captchaConfigurationSuccessorProfile), 1)
	if _, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, selectedLegacy); err == nil {
		t.Fatal("new profile reinterpreted the old one-to-two transition")
	}
	_, _, kernel := coordinatorFixture(t)
	if _, err := KernelPlanDigest(codecBinding(), [32]byte{1}, kernel); err != nil {
		t.Fatal("baseline kernel-only plan is invalid", err)
	}
	kernel.CaptchaConfigurationSuccessor = true
	if _, err := KernelPlanDigest(codecBinding(), [32]byte{1}, kernel); err == nil {
		t.Fatal("kernel-only encoding silently omitted successor selector")
	}
}

func TestCaptchaConfigurationSuccessorProjectionRequiresExactReceiptAndOriginalEvent(t *testing.T) {
	for _, mismatch := range []string{"receipt predecessor", "receipt successor", "receipt operation", "original event"} {
		t.Run(mismatch, func(t *testing.T) {
			_, command, plan := configurationSuccessorPlanFixture(t, 2)
			spec, _ := command.Feature()
			receipt := identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}
			switch mismatch {
			case "receipt predecessor":
				receipt.BeforeVersion = 1
			case "receipt successor":
				receipt.AfterVersion = 4
			case "receipt operation":
				receipt.Operation = identity.CaptchaSiteDisableOperation()
			case "original event":
				spec.Fields[0].Value.Text = "BgYGBgYGBgYGBgYGBgYGBg"
				var err error
				command, err = identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal(err)
				}
			}
			work := Work{state: &workState{binding: spec.Binding, feature: plan.Feature, featureReceipt: &receipt, featureCommitCommand: &command}}
			if event, err := canonicalConfigurationLifecycle(work, *plan.Lifecycle, time.Unix(100, 0)); err == nil || event.Valid() {
				t.Fatal("mismatched participant receipt or original event produced canonical publication")
			}
		})
	}
}

type configurationSuccessorObservingOwner struct {
	*siteFeaturePlanProbe
	selected bool
}

func (owner *configurationSuccessorObservingOwner) ValidateFeatureCommand(_ identity.Command, plan CommandPlan) error {
	owner.selected = plan.CaptchaConfigurationSuccessor
	if !owner.selected || plan.Lifecycle == nil || plan.Lifecycle.BeforeVersion != 2 || plan.Lifecycle.AfterVersion != 3 {
		return invalidPlan()
	}
	return nil
}

func TestCaptchaConfigurationSuccessorRetainsSelectorAtNativeValidationBoundary(t *testing.T) {
	c, command, plan := configurationSuccessorPlanFixture(t, 2)
	spec, _ := command.Feature()
	plan.CaptchaConfigurationSuccessor = true
	reg := CaptchaSiteConfigurationChangeRegistration()
	owner := &configurationSuccessorObservingOwner{siteFeaturePlanProbe: &siteFeaturePlanProbe{featureRegistryContributor{descriptor: reg.Contributor, operations: []identity.FeatureOperation{reg.Operation}}}}
	entries := make([]Contributor, len(c.registry.state.entries))
	for i, entry := range c.registry.state.entries {
		entries[i] = entry.contributor
	}
	entries[3] = owner
	registry, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err != nil || !owner.selected {
		t.Fatal("coordinator omitted explicit successor selection from native validation snapshot", err)
	}
}

func TestCaptchaConfigurationSuccessorDoesNotWidenSiteSiblings(t *testing.T) {
	for _, registration := range []FeatureRegistration{CaptchaSiteDisableRegistration(), CaptchaSiteSecretRotateRegistration()} {
		_, command, plan := configurationSuccessorPlanFixture(t, 2)
		spec, _ := command.Feature()
		spec.Binding.OperationID, spec.Binding.SchemaID = registration.Operation.OperationID, registration.Operation.SchemaID
		plan.Feature = &registration
		plan.Lifecycle.EventType = recordFeatureEvent(registration)
		if validCanonicalSitePlan(spec.Binding, plan) {
			t.Fatal("unselected sibling operation acquired successor revisions")
		}
		plan.CaptchaConfigurationSuccessor = true
		if validCanonicalSitePlan(spec.Binding, plan) {
			t.Fatal("selected configuration profile widened disablement or secret rotation")
		}
		plan.CaptchaConfigurationSuccessor = false
		plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion = 1, 2
		if !validCanonicalSitePlan(spec.Binding, plan) {
			t.Fatal("legacy sibling operation lost one-to-two admission")
		}
	}
}
