package postgres

import (
	"bytes"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type legalHoldProfile struct {
	name         string
	registration FeatureRegistration
	operation    string
	schema       string
	action       string
	lifecycle    string
}

func legalHoldProfiles() []legalHoldProfile {
	return []legalHoldProfile{
		{"create", AuditRetentionLegalHoldCreateRegistration(), "identity.audit-retention.legal-hold.create", "identity-audit-retention-legal-hold-create-v1", "identity.audit_retention.create_legal_hold", "identity.audit_retention.legal_hold_created.v1"},
		{"update", AuditRetentionLegalHoldUpdateRegistration(), "identity.audit-retention.legal-hold.update", "identity-audit-retention-legal-hold-update-v1", "identity.audit_retention.update_legal_hold", "identity.audit_retention.legal_hold_updated.v1"},
		{"release", AuditRetentionLegalHoldReleaseRegistration(), "identity.audit-retention.legal-hold.release", "identity-audit-retention-legal-hold-release-v1", "identity.audit_retention.release_legal_hold", "identity.audit_retention.legal_hold_released.v1"},
	}
}

func legalHoldFixture(t *testing.T, p legalHoldProfile) (*Coordinator, identity.Command, CommandPlan, *auditPolicyAdmissionCombined) {
	t.Helper()
	want := FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "audit", OperationID: p.operation, SchemaID: p.schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	if p.registration != want {
		t.Fatalf("%s registration = %#v, want %#v", p.name, p.registration, want)
	}
	return auditOwnedAdmissionFixture(t, p.registration, "audit_retention_legal_hold", "hold-1", p.lifecycle, p.action)
}

func TestAuditRetentionLegalHoldSameInstanceRoundTrip(t *testing.T) {
	for _, p := range legalHoldProfiles() {
		t.Run(p.name, func(t *testing.T) {
			c, command, plan, combined := legalHoldFixture(t, p)
			spec, _ := command.Feature()
			prepared, err := c.PrepareCommandPlan(spec.Binding, command, plan)
			if err != nil {
				t.Fatal("same-instance legal-hold plan was not prepared", err)
			}
			selected, err := c.registry.selectFeatureOperation(*prepared.Feature)
			if err != nil || selected.contributor != combined || len(prepared.Contributors) != 3 {
				t.Fatal("feature and audit did not retain their single registered instance", err)
			}
			claim, err := prepareClaim(command, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
			wire, err := encodeFeaturePlan(spec.Binding, fingerprint, prepared)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := decodeFeaturePlan(spec.Binding, fingerprint, wire)
			if err != nil || !reflect.DeepEqual(decoded, prepared) {
				t.Fatalf("legal-hold plan did not survive native decode: %v", err)
			}
			others := []string{"identity.audit_retention.change_policy", "identity.audit_retention.delete_records"}
			for _, q := range legalHoldProfiles() {
				if q.action != p.action {
					others = append(others, q.action)
				}
			}
			for _, other := range others {
				changed := bytes.Replace(wire, cborText(p.action), cborText(other), 1)
				if bytes.Equal(changed, wire) {
					t.Fatal("audit-action mutation was not applied")
				}
				// A persisted plan that no longer matches its profile is
				// treated as journal corruption, never as a usable plan.
				if _, err := decodeFeaturePlan(spec.Binding, fingerprint, changed); err != (identity.UnavailableError{}) {
					t.Fatalf("decoded %s with protected event %s = %v, want unavailable", p.name, other, err)
				}
				altered := prepared
				altered.Audits = append([]AuditPlan(nil), prepared.Audits...)
				altered.Audits[0].EventType = other
				if _, err := c.PrepareCommandPlan(spec.Binding, command, altered); err != invalidPlan() {
					t.Fatalf("admitted %s with protected event %s = %v, want invalid plan", p.name, other, err)
				}
			}
		})
	}
}

func TestAuditRetentionLegalHoldRejectsWrongEffects(t *testing.T) {
	for _, p := range legalHoldProfiles() {
		for _, test := range []struct {
			name   string
			mutate func(*CommandPlan)
		}{
			{"sibling event", func(pl *CommandPlan) {
				for _, q := range legalHoldProfiles() {
					if q.action != p.action {
						pl.Audits[0].EventType = q.action
						return
					}
				}
			}},
			{"policy event", func(pl *CommandPlan) { pl.Audits[0].EventType = "identity.audit_retention.change_policy" }},
			{"policy subject", func(pl *CommandPlan) { pl.SubjectType = "audit_retention_policy" }},
			{"other subject", func(pl *CommandPlan) { pl.SubjectType = "user" }},
			{"sibling lifecycle", func(pl *CommandPlan) {
				for _, q := range legalHoldProfiles() {
					if q.lifecycle != p.lifecycle {
						pl.Lifecycle.EventType = q.lifecycle
						return
					}
				}
			}},
			{"policy lifecycle", func(pl *CommandPlan) { pl.Lifecycle.EventType = "identity.audit_retention.policy_changed.v1" }},
			{"ordinary retention", func(pl *CommandPlan) { pl.Audits[0].RetentionClass = "standard" }},
			{"no lifecycle", func(pl *CommandPlan) { pl.Lifecycle = nil }},
			{"missing audit feature", func(pl *CommandPlan) {
				pl.Contributors = []ContributorDescriptor{pl.Contributors[0], pl.Contributors[2]}
			}},
			{"two audit slots", func(pl *CommandPlan) { extra := pl.Audits[0]; extra.EventIndex++; pl.Audits = append(pl.Audits, extra) }},
		} {
			t.Run(p.name+"/"+test.name, func(t *testing.T) {
				c, command, plan, _ := legalHoldFixture(t, p)
				spec, _ := command.Feature()
				test.mutate(&plan)
				if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
					t.Fatal("invalid legal-hold declaration was prepared")
				}
			})
		}
	}
}

func TestAuditRetentionLegalHoldRegistrationRejectsOtherTuples(t *testing.T) {
	for _, p := range legalHoldProfiles() {
		for _, test := range []struct {
			name   string
			mutate func(*FeatureRegistration)
		}{
			{"owner", func(r *FeatureRegistration) { r.Operation.Owner = "audit/other" }},
			{"schema", func(r *FeatureRegistration) { r.Operation.SchemaID = "audit-legal-hold-other-v1" }},
			{"schema version", func(r *FeatureRegistration) { r.Operation.SchemaVersion++ }},
			{"no record", func(r *FeatureRegistration) { r.Operation.RecordRequirement = identity.FeatureRecordOmitted }},
			{"record subject", func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectRecord }},
			{"anonymous subject", func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow }},
			{"contributor contract", func(r *FeatureRegistration) { r.Contributor.ContractID = "audit.other" }},
			{"sibling schema", func(r *FeatureRegistration) {
				for _, q := range legalHoldProfiles() {
					if q.schema != p.schema {
						r.Operation.SchemaID = q.schema
						return
					}
				}
			}},
		} {
			t.Run(p.name+"/"+test.name, func(t *testing.T) {
				registration := p.registration
				test.mutate(&registration)
				phase := &auditPolicyAdmissionCombined{&auditPolicyAdmissionExecution{&auditPolicyAdmissionDeclaration{registration}}}
				if _, err := NewContributorRegistry([]Contributor{phase}); err == nil {
					t.Fatal("closed legal-hold operation accepted an altered registration tuple")
				}
			})
		}
	}
}
