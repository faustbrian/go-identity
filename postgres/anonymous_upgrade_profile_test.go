package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func anonymousUpgradeProfileIntent(t *testing.T) AnonymousUpgradeProfileIntent {
	t.Helper()
	b, _ := anonymousUpgradePlanFixture(t)
	b.RecordID = "AAAAAAAAAAAAAAAAAAAAAw"
	return AnonymousUpgradeProfileIntent{Binding: b, SourceVersion: 3, TargetVersion: 17, Configuration: [32]byte{1}, NameDigest: [32]byte{2}}
}

func TestAnonymousUpgradeProfileIntentBindsExactSelectedTransfer(t *testing.T) {
	i := anonymousUpgradeProfileIntent(t)
	fields, err := AnonymousUpgradeProfileFields(i)
	if err != nil {
		t.Fatal("selected display-name intent rejected", err)
	}
	c := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: i.Binding, Operation: anonymousUpgradeOperation(), Fields: fields})
	if err := validateAnonymousUpgradeProfileCommand(c, i); err != nil {
		t.Fatal("original selected command rejected", err)
	}
	for _, change := range []func(*AnonymousUpgradeProfileIntent){
		func(v *AnonymousUpgradeProfileIntent) { v.SourceVersion++ },
		func(v *AnonymousUpgradeProfileIntent) { v.TargetVersion++ },
		func(v *AnonymousUpgradeProfileIntent) { v.Configuration[0]++ },
		func(v *AnonymousUpgradeProfileIntent) { v.NameDigest[0]++ },
		func(v *AnonymousUpgradeProfileIntent) { v.Binding.TenantID = "foreign" },
		func(v *AnonymousUpgradeProfileIntent) { v.Binding.RecordID = string(v.Binding.UserID) },
	} {
		changed := i
		change(&changed)
		if validateAnonymousUpgradeProfileCommand(c, changed) == nil {
			t.Fatal("changed source, target or selected transfer retained original intent")
		}
	}
	for _, change := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[1:] },
		func(s *identity.FeatureCommandSpec) {
			for n := range s.Fields {
				if s.Fields[n].Name == "anonymous.profile.selection" {
					s.Fields[n].Value.Text = "identifier.email:keep_source"
				}
			}
		},
		func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "anonymous.profile.extra", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
		},
	} {
		spec, _ := c.Feature()
		change(&spec)
		other := featureCodecCommand(t, spec)
		if validateAnonymousUpgradeProfileCommand(other, i) == nil {
			t.Fatal("unsupported or incomplete transfer declaration accepted")
		}
	}
	if _, err := AnonymousUpgradeProfileFields(AnonymousUpgradeProfileIntent{}); err == nil {
		t.Fatal("zero intent accepted")
	}
	if _, err := json.Marshal(i); err == nil || bytes.Contains([]byte(fmt.Sprintf("%#v", i)), []byte(i.Binding.RecordID)) {
		t.Fatal("transfer intent implicitly disclosed")
	}
}

func TestAnonymousUpgradeProfileReadsAdmittedSourceAndPreservesTargetOracle(t *testing.T) {
	schema := storageSchema()
	schema.ID = "guest-display"
	schema.Fields = []identity.FieldPolicy{{Name: "guest_name", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}}
	source := identity.ProfileRecord{User: identity.User{TenantID: "tenant", ID: "guest", Status: identity.StatusActive, Version: 3}, Profile: identity.UserProfile{ID: "guest", TenantID: "tenant", Version: 3, AdditionalFields: []identity.AttributeUpdate{{Name: "guest_name", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Guest display"}}}}}}
	name, err := anonymousUpgradeSourceName(schema, "guest_name", source)
	if err != nil || name != "Guest display" {
		t.Fatal("admitted system source display was not selected", err)
	}
	for _, change := range []func(*identity.ProfileRecord){
		func(r *identity.ProfileRecord) { r.User.Status = identity.StatusDeleted },
		func(r *identity.ProfileRecord) { r.Profile.AdditionalFields = nil },
		func(r *identity.ProfileRecord) { r.Profile.AdditionalFields[0].Value.Scalar.String = "" },
		func(r *identity.ProfileRecord) { r.Profile.AdditionalFields[0].Value.Scalar.String = "private\nname" },
	} {
		changed := source
		changed.Profile.AdditionalFields = append([]identity.AttributeUpdate(nil), source.Profile.AdditionalFields...)
		change(&changed)
		if _, err := anonymousUpgradeSourceName(schema, "guest_name", changed); err == nil {
			t.Fatal("inactive or invalid source name selected")
		}
	}
	before := identity.UserProfile{ID: "permanent", TenantID: "tenant", Version: 17, Name: "Permanent display", Image: "https://example.invalid/permanent.png", AdditionalFields: storageValues()[:1]}
	after := mergedProfileUpdate(before, identity.ProfileUpdateCommand{Name: name})
	if after.Name != name || after.Version != before.Version || after.ID != before.ID || after.TenantID != before.TenantID || after.Image != before.Image || !reflect.DeepEqual(after.AdditionalFields, before.AdditionalFields) || before.Name != "Permanent display" {
		t.Fatal("name transfer changed unrelated target profile state")
	}
	var d *AnonymousUpgradeProfileDomain
	if _, err := NewAnonymousUpgradeProfileDomain(nil, AnonymousUpgradeProfileConfig{}); err == nil {
		t.Fatal("absent repository admitted")
	}
	if _, err := d.Apply(context.Background(), Work{}, nil, identity.Command{}, AnonymousUpgradeProfileIntent{}); err == nil {
		t.Fatal("zero Work invented target profile effect")
	}
}

type anonymousUpgradeProfileProbe struct {
	anonymousUpgradeProbe
	intent   AnonymousUpgradeProfileIntent
	required bool
}

func (p *anonymousUpgradeProfileProbe) AnonymousUpgradeProfile(command identity.Command) (AnonymousUpgradeProfileIntent, bool, error) {
	if command != p.expected {
		return AnonymousUpgradeProfileIntent{}, false, invalidAnonymousUpgradeProfile()
	}
	return p.intent, p.required, nil
}

func TestAnonymousUpgradeProfileSelectionAndMissingEffectFence(t *testing.T) {
	i := anonymousUpgradeProfileIntent(t)
	fields, err := AnonymousUpgradeProfileFields(i)
	if err != nil {
		t.Fatal(err)
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: i.Binding, Operation: anonymousUpgradeOperation(), Fields: fields})
	p := &anonymousUpgradeProfileProbe{anonymousUpgradeProbe: anonymousUpgradeProbe{expected: command}, intent: i, required: true}
	if got, required, err := anonymousUpgradeProfileSelection(p, command); err != nil || !required || got != i {
		t.Fatal("original typed selected effect rejected", err)
	}
	legacy := &anonymousUpgradeProbe{expected: command}
	if _, _, err := anonymousUpgradeProfileSelection(legacy, command); err == nil {
		t.Fatal("untyped legacy owner claimed a transfer")
	}
	declined := *p
	declined.required, declined.intent = false, AnonymousUpgradeProfileIntent{}
	if _, _, err := anonymousUpgradeProfileSelection(&declined, command); err == nil {
		t.Fatal("native declined transfer but retained its command fields")
	}
	plain := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: i.Binding, Operation: anonymousUpgradeOperation(), Fields: []identity.FeatureField{{Name: "original.guest", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: i.Binding.RecordID}}}})
	if _, required, err := anonymousUpgradeProfileSelection(legacy, plain); err != nil || required {
		t.Fatal("ordinary legacy no-transfer profile changed", err)
	}
	registration := &FeatureRegistration{Contributor: p.Descriptor(), Operation: anonymousUpgradeOperation()}
	life := &LifecyclePlan{EventType: "anonymous.upgraded.v1", BeforeVersion: 1, AfterVersion: 2}
	plan := &admittedKernelPlan{binding: i.Binding, feature: registration, lifecycle: life, fingerprint: [32]byte{1}}
	newWork := func() Work {
		return Work{state: &workState{ctx: t.Context(), binding: i.Binding, generation: 1, feature: registration, lifecycle: &workLifecycle{plan: *life}, featureInvocation: p, featureApplying: true, featureApplyCommand: &command, execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 1}}}}}
	}
	disposal := AnonymousDisposalIntent{Snapshot: AnonymousDisposalSnapshot{Authority: AnonymousAuthorityRecord{User: identity.User{TenantID: i.Binding.TenantID, ID: identity.UserID(i.Binding.RecordID), Status: identity.StatusActive, Version: i.SourceVersion}}}}
	repository := &Repository{}
	work := newWork()
	if _, err := (&AnonymousDisposalDomain{repository: repository}).ApplyUpgrade(t.Context(), work, p, command, disposal); err == nil || work.state.failed == nil {
		t.Fatal("missing selected profile effect reached guest disposal or did not poison Work")
	}
	for _, mode := range []string{"original", "foreign-repository", "changed-source-version", "reconstructed-command"} {
		t.Run(mode, func(t *testing.T) {
			work := newWork()
			work.state.anonymousUpgradeProfile = &anonymousUpgradeProfileProgress{domain: &AnonymousUpgradeProfileDomain{repository: repository}, intent: i}
			actualRepository, actualDisposal, actualCommand := repository, disposal, command
			switch mode {
			case "foreign-repository":
				actualRepository = &Repository{}
			case "changed-source-version":
				actualDisposal.Snapshot.Authority.User.Version++
			case "reconstructed-command":
				spec, _ := command.Feature()
				actualCommand = featureCodecCommand(t, spec)
			}
			err := requireAnonymousUpgradeProfileEffect(t.Context(), work, p, actualCommand, actualDisposal, false, actualRepository)
			if (err == nil) != (mode == "original") {
				t.Fatal("selected same-Work effect fence lost exact original custody", err)
			}
		})
	}
}
