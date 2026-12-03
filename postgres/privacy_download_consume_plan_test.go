package postgres

import "testing"

func TestPrivacyDownloadExecutionIsClosedToOneUseAndCompletionAudit(t *testing.T) {
	for _, variant := range []struct {
		name   string
		change func(*CommandPlan)
	}{
		{name: "exact native download"},
		{name: "issuance descriptor cannot consume", change: func(p *CommandPlan) { p.Feature.Contributor = PrivacyExportDownloadIssuanceDescriptor() }},
		{name: "unknown publication", change: func(p *CommandPlan) { p.PrivacyExportDownloadGeneration = 0 }},
		{name: "wrong protected audit", change: func(p *CommandPlan) { p.Audits[0].EventType = privacyDownloadIssuanceAudit }},
		{name: "related lifecycle advance", change: func(p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "identity.privacy_export.download.v1", BeforeVersion: 7, AfterVersion: 8}
		}},
		{name: "unbounded capability", change: func(p *CommandPlan) { p.Capability.MaxUses = 2 }},
		{name: "missing capability", change: func(p *CommandPlan) { p.Capability = nil }},
		{name: "unrelated capability purpose", change: func(p *CommandPlan) { p.Capability.Purpose = "identity.magic-link.consume" }},
		{name: "grant reissuance", change: func(p *CommandPlan) { p.CapabilityIssuance = &CapabilityIssuancePlan{} }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			b, plan := privacyDownloadIssuancePlanFixture(t)
			op := PrivacyExportDownloadOperation()
			b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
			grant := plan.CapabilityIssuance.Grants[0]
			plan.Capability, plan.CapabilityIssuance = &grant, nil
			plan.Feature = &FeatureRegistration{Operation: op, Contributor: PrivacyExportDownloadDescriptor()}
			plan.Contributors[1] = plan.Feature.Contributor
			plan.Contributors[3].ContractID = "capability.one-use"
			plan.Audits[0].EventType = "identity.privacy_export.download"
			if variant.change != nil {
				variant.change(&plan)
			}
			if got := validPrivacyDownloadConsumptionPlan(b, plan); got != (variant.change == nil) {
				t.Fatalf("exact native consumption admission = %t", got)
			}
			if variant.change == nil && (validateCapabilityPlan(b, plan.Capability) != nil || !usesStandardCapabilityExecution(op)) {
				t.Fatal("the native download does not reach the existing one-use participant")
			}
			fp := [32]byte{13}
			wire, err := encodeFeaturePlan(b, fp, plan)
			if variant.change != nil {
				if err == nil {
					t.Fatal("durable plan encoding accepted invalid download custody")
				}
				return
			}
			if err != nil {
				t.Fatal("durable plan encoding rejected exact download custody", err)
			}
			retained, err := decodeFeaturePlan(b, fp, wire)
			if err != nil || retained.Capability == nil || *retained.Capability != *plan.Capability ||
				retained.PrivacyExportDownloadGeneration != plan.PrivacyExportDownloadGeneration || retained.Lifecycle != nil {
				t.Fatal("historical download plan lost one-use metadata or changed lifecycle", err)
			}
		})
	}
}
