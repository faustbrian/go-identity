package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyExportCancellationPlanFreezesOriginalVersionAndAudit(t *testing.T) {
	b, plan := privacyDownloadIssuancePlanFixture(t)
	registration := PrivacyExportCancellationRegistration()
	b.OperationID, b.SchemaID, b.SchemaVersion = registration.Operation.OperationID, registration.Operation.SchemaID, registration.Operation.SchemaVersion
	plan.Contributors = plan.Contributors[:3]
	plan.Contributors[1] = registration.Contributor
	plan.Feature, plan.CapabilityIssuance = &registration, nil
	plan.PrivacyExportDownloadGeneration, plan.PrivacyExportCancellationVersion = 0, 7
	plan.Audits[0].EventType = PrivacyExportCancellationAudit
	wire, err := encodeFeaturePlan(b, [32]byte{1}, plan)
	if err != nil {
		t.Fatal("cancellation did not admit its exact protected journal plan", err)
	}
	decoded, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || decoded.PrivacyExportCancellationVersion != 7 || decoded.Lifecycle != nil || decoded.Capability != nil || decoded.Audits[0] != plan.Audits[0] {
		t.Fatal("durable plan did not preserve the exact cancellation authority and audit shape", err)
	}
	for _, row := range []struct {
		name string
		edit func(*CommandPlan)
	}{
		{"missing status version", func(p *CommandPlan) { p.PrivacyExportCancellationVersion = 0 }},
		{"download plan substitution", func(p *CommandPlan) { p.PrivacyExportDownloadGeneration = 7 }},
		{"foreign effect owner", func(p *CommandPlan) { p.Feature.Contributor = PrivacyExportDownloadIssuanceDescriptor() }},
		{"unprotected audit", func(p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
		{"extra lifecycle", func(p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "identity.deletion", BeforeVersion: 7, AfterVersion: 8}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			changed := plan
			feature := *plan.Feature
			changed.Feature = &feature
			changed.Audits = append([]AuditPlan(nil), plan.Audits...)
			row.edit(&changed)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, changed); err == nil {
				t.Fatal("closed cancellation plan admitted substituted authority or effects")
			}
		})
	}
	fields := []identity.FeatureField{
		{Name: "privacy-cancel.session", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "session-a"}},
		{Name: "privacy-cancel.session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}},
		{Name: "privacy-cancel.export-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
		{Name: "privacy-cancel.origin", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "https://identity.example.test"}},
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: registration.Operation, Fields: fields})
	if err != nil || !privacyExportCancellationCommand(command, 7) || privacyExportCancellationCommand(command, 8) {
		t.Fatal("original command did not bind exactly one status-derived version", err)
	}
}
