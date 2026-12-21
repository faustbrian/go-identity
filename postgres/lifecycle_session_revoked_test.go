package postgres

import (
	"bytes"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type sessionRevokedPlanOutbox struct {
	siteRecoveryPlanPhases
	schema identity.LifecycleEventSchemaV1
}

func (c *sessionRevokedPlanOutbox) CanonicalSessionRevokedLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return c.schema
}

func sessionRevokedPlanFixture(t *testing.T, schema identity.LifecycleEventSchemaV1) (*Coordinator, identity.Command, CommandPlan) {
	t.Helper()
	c, _, _ := featurePlanFixture(t)
	w, command, plan, _ := sessionRevokedStagingFixture(t)
	reg := *w.state.feature
	owner := &siteFeaturePlanProbe{featureRegistryContributor{descriptor: reg.Contributor, operations: []identity.FeatureOperation{reg.Operation}}}
	legacy := siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[2].descriptor}}
	var outbox Contributor = &legacy
	if schema != "" {
		outbox = &sessionRevokedPlanOutbox{siteRecoveryPlanPhases: legacy, schema: schema}
	}
	r, err := NewContributorRegistry([]Contributor{
		&siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[0].descriptor}},
		&siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[1].descriptor}}, outbox, owner,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.registry, plan.Contributors = r, r.Descriptors()
	return c, command, plan
}

func sessionRevokedStagingFixture(t *testing.T) (Work, identity.Command, CommandPlan, time.Time) {
	t.Helper()
	w, record, auditPlan := auditFixture(t)
	reg := FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-one", SchemaID: "session-revoke-one-canonical", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1},
	}
	b := w.state.binding
	b.TenantID, b.UserID, b.ActorID = "AgICAgICAgICAgICAgICAg", "AwMDAwMDAwMDAwMDAwMDAw", "AwMDAwMDAwMDAwMDAwMDAw"
	b.ActorKind = authorization.SubjectUser
	b.RecordID, b.CorrelationID = "BAQEBAQEBAQEBAQEBAQEBA", string(b.CommandID)
	b.OperationID, b.SchemaID, b.SchemaVersion = reg.Operation.OperationID, reg.Operation.SchemaID, 1
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: reg.Operation, Fields: []identity.FeatureField{
		{Name: "lifecycle.event-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(event)}},
		{Name: "session.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: b.RecordID}},
		{Name: "session.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
		{Name: "session.expires", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "2026-01-01T00:00:00Z"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	w.state.binding, w.state.feature, w.state.subjectType = b, &reg, "session"
	w.state.featureReceipt = &identity.FeatureReceipt{Operation: reg.Operation, BeforeVersion: 7, AfterVersion: 8}
	w.state.featureCommitCommand = &command
	record = changedAudit(t, record, func(in *audit.RecordInput) {
		in.Action, in.Subject.Type, in.Subject.ID = "identity.session.revoke", "session", b.RecordID
		in.Actor.ID = string(b.ActorID)
		in.Context.TenantID, in.Context.CorrelationID = string(b.TenantID), b.CorrelationID
		in.Attributes["aggregate.type"], in.Attributes["aggregate.id"] = "session", b.RecordID
		in.Attributes["aggregate.before_version"], in.Attributes["aggregate.after_version"] = "7", "8"
	}, "", true)
	auditPlan.EventType = record.Action()
	auditPlan.RetentionClass = "standard"
	auditPlan.BindingDigest, err = FeatureAuditBindingDigest(b, reg.Operation, "session", record)
	if err != nil {
		t.Fatal("feature audit binding fixture", err)
	}
	if err := bindAuditPlans(w, []AuditPlan{auditPlan}); err != nil {
		t.Fatal("feature audit plan fixture", err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal("feature audit staging fixture", err)
	}
	life := LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: 7, AfterVersion: 8, CanonicalEventID: event}
	return w, command, CommandPlan{Feature: &reg, SubjectType: "session", Lifecycle: &life, Audits: []AuditPlan{auditPlan}}, time.Date(2026, 12, 21, 0, 0, 0, 123000, time.UTC)
}

func TestCanonicalSessionRevokedCommandMatchesOriginalEvent(t *testing.T) {
	_, command, plan, _ := sessionRevokedStagingFixture(t)
	if !canonicalLifecycleCommandMatches(command, plan) {
		t.Fatal("original selected session event is not bound to retained plan")
	}
}

func TestCanonicalSessionRevokedStagesOriginalEnvelopeBesideScalarEvent(t *testing.T) {
	w, command, plan, occurredAt := sessionRevokedStagingFixture(t)
	before, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if err := bindLifecyclePlan(w, plan.Lifecycle); err != nil {
		t.Fatal(err)
	}
	if err := w.StageLifecycle(0, occurredAt); err != nil {
		t.Fatal("selected native receipt could not stage canonical session event", err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		t.Fatal("session event missing", err)
	}
	event := events[0]
	b := w.state.binding
	if event.ID != lifecycleEventID(b.CommandID, 0) || event.CommandID != b.CommandID || event.TenantID != b.TenantID || event.UserID != b.UserID || event.OperationID != b.OperationID || event.SubjectType != "session" || event.SubjectID != b.RecordID || event.BeforeVersion != 7 || event.AfterVersion != 8 || event.OccurredAt != occurredAt {
		t.Fatal("canonical staging changed existing scalar event")
	}
	spec := event.CanonicalEnvelope.Record()
	if !event.CanonicalEnvelope.Valid() || spec.EventID != plan.Lifecycle.CanonicalEventID || spec.CommandID != b.CommandID || spec.TenantID != b.TenantID || spec.AggregateID != identity.SubjectID(b.RecordID) || spec.AggregateKind != identity.LifecycleAggregateSessionV1 || spec.AggregateVersion != 8 || spec.SessionRevoked.BeforeVersion != 7 || spec.Schema != identity.LifecycleSessionRevokedV1 || spec.SchemaMajor != 1 || spec.OccurredAtMicroseconds != occurredAt.UnixMicro() || spec.PolicyVersion != b.PolicyVersion || spec.Actor.ID != identity.SubjectID(b.ActorID) || spec.Actor.Kind != b.ActorKind || spec.CorrelationID != identity.CommandID(b.CorrelationID) {
		t.Fatal("canonical session projection lost its exact original binding")
	}
	after, err := prepareClaim(*w.state.featureCommitCommand, [32]byte{1})
	if err != nil || !bytes.Equal(before.canonical, after.canonical) {
		t.Fatal("staging changed original source intent or lifetime", err)
	}
	if w.state.featureReceipt.BeforeVersion != 7 || w.state.featureReceipt.AfterVersion != 8 {
		t.Fatal("staging replaced the original journal transition")
	}
}

func TestCanonicalSessionRevokedUsesExistingOriginalCommandFingerprint(t *testing.T) {
	_, command, _, _ := sessionRevokedStagingFixture(t)
	first, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	replayed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepareClaim(replayed, [32]byte{1})
	if err != nil || !bytes.Equal(first.canonical, second.canonical) || claimFingerprint([32]byte{1}, first.canonical) != claimFingerprint([32]byte{1}, second.canonical) {
		t.Fatal("original event changed under replay", err)
	}
	other, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	for i := range spec.Fields {
		if spec.Fields[i].Name == "lifecycle.event-id" {
			spec.Fields[i].Value.Text = string(other)
		}
	}
	changed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	third, err := prepareClaim(changed, [32]byte{1})
	if err != nil || bytes.Equal(first.canonical, third.canonical) || claimFingerprint([32]byte{1}, first.canonical) == claimFingerprint([32]byte{1}, third.canonical) {
		t.Fatal("changed original event reused command fingerprint", err)
	}
}

func TestCanonicalSessionRevokedPlanRetainsOriginalEventAndRejectsLegacyOutbox(t *testing.T) {
	c, command, plan := sessionRevokedPlanFixture(t, identity.LifecycleSessionRevokedV1)
	spec, _ := command.Feature()
	prepared, err := c.PrepareCommandPlan(spec.Binding, command, plan)
	if err != nil {
		t.Fatal("exact native session and canonical outbox not admitted", err)
	}
	wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, wire)
	if err != nil || parsed.Lifecycle == nil || *parsed.Lifecycle != *plan.Lifecycle || parsed.Feature == nil || *parsed.Feature != *plan.Feature {
		t.Fatal("retained selected session declaration changed", err)
	}
	for _, schema := range []identity.LifecycleEventSchemaV1{"", identity.LifecycleIdentityCreatedV1} {
		legacy, original, originalPlan := sessionRevokedPlanFixture(t, schema)
		if _, err := legacy.PrepareCommandPlan(spec.Binding, original, originalPlan); err == nil {
			t.Fatal("selected session silently fell back to unsupported outbox", schema)
		}
	}
	plan.Lifecycle.CanonicalEventID = ""
	if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
		t.Fatal("selected session downgraded to scalar-only publication")
	}
}

func TestCanonicalSessionRevokedRejectsMismatchedSourcePlanAndReceipts(t *testing.T) {
	for name, mutate := range map[string]func(Work, *identity.Command, *CommandPlan){
		"missing receipt": func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureReceipt = nil },
		"foreign receipt operation": func(w Work, _ *identity.Command, _ *CommandPlan) {
			w.state.featureReceipt.Operation.SchemaID = "session-revoke-one"
		},
		"wrong receipt predecessor": func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureReceipt.BeforeVersion++ },
		"wrong receipt successor":   func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureReceipt.AfterVersion++ },
		"missing retained command":  func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureCommitCommand = nil },
		"foreign retained tenant": func(w Work, command *identity.Command, _ *CommandPlan) {
			spec, _ := command.Feature()
			spec.Binding.TenantID = "BQUFBQUFBQUFBQUFBQUFBQ"
			*command, _ = identity.NewFeatureCommand(spec)
			w.state.featureCommitCommand = command
		},
		"wrong retained source version": func(w Work, command *identity.Command, _ *CommandPlan) {
			spec, _ := command.Feature()
			for i := range spec.Fields {
				if spec.Fields[i].Name == "session.version" {
					spec.Fields[i].Value.Uint64++
				}
			}
			*command, _ = identity.NewFeatureCommand(spec)
			w.state.featureCommitCommand = command
		},
		"wrong selected event": func(_ Work, _ *identity.Command, p *CommandPlan) {
			p.Lifecycle.CanonicalEventID = "BQUFBQUFBQUFBQUFBQUFBQ"
		},
		"missing selected event":  func(_ Work, _ *identity.Command, p *CommandPlan) { p.Lifecycle.CanonicalEventID = "" },
		"foreign selected schema": func(_ Work, _ *identity.Command, p *CommandPlan) { p.Lifecycle.EventType = "session_family.revoked.v1" },
		"wrong index":             func(_ Work, _ *identity.Command, p *CommandPlan) { p.Lifecycle.EventIndex = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			w, command, plan, at := sessionRevokedStagingFixture(t)
			mutate(w, &command, &plan)
			if err := bindLifecyclePlan(w, plan.Lifecycle); err != nil {
				return
			}
			if err := w.StageLifecycle(plan.Lifecycle.EventIndex, at); err == nil {
				t.Fatal("mismatched or missing native evidence staged selected event")
			}
			if records, err := w.StagedLifecycle(); err == nil || records != nil {
				t.Fatal("failed selected staging left a usable event")
			}
		})
	}
}

func TestCanonicalSessionRevokedLegacyScalarStagingUnchanged(t *testing.T) {
	w, command, plan, at := sessionRevokedStagingFixture(t)
	reg := *w.state.feature
	reg.Operation.SchemaID = "session-revoke-one"
	w.state.feature = &reg
	w.state.binding.SchemaID = reg.Operation.SchemaID
	w.state.featureReceipt, w.state.featureCommitCommand = nil, nil
	plan.Lifecycle.CanonicalEventID = ""
	if err := bindLifecyclePlan(w, plan.Lifecycle); err != nil {
		t.Fatal(err)
	}
	if err := w.StageLifecycle(0, at); err != nil {
		t.Fatal(err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 || events[0].CanonicalEnvelope.Valid() || events[0].BeforeVersion != 7 || events[0].AfterVersion != 8 {
		t.Fatal("legacy scalar revocation changed", err)
	}
	if canonicalLifecycleCommandMatches(command, plan) {
		t.Fatal("selected original command accepted a legacy scalar plan")
	}
}

type sessionRevokedNoFinalPhase struct{ FeatureExecutionContributor }

func TestCanonicalSessionRevokedRequiresOriginalSourceFinalCheck(t *testing.T) {
	c, command, plan := sessionRevokedPlanFixture(t, identity.LifecycleSessionRevokedV1)
	phase, ok := c.registry.state.entries[3].contributor.(FeatureExecutionContributor)
	if !ok {
		t.Fatal("fixture has no native phase")
	}
	if err := validateFeatureCommand(&sessionRevokedNoFinalPhase{phase}, command, plan); err == nil {
		t.Fatal("selected session source admitted without native final authority check")
	}
}

func TestCanonicalSessionRevokedPlanRejectsForeignOrUnsupportedProfiles(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"legacy schema": func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaID = "session-revoke-one"
			p.Feature.Operation.SchemaID = b.SchemaID
		},
		"foreign contributor": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.session.other"
		},
		"family subject": func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "session_family" },
		"family event":   func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "session_family.revoked.v1" },
		"other audit": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Audits[0].EventType = "identity.session.revoke-all"
		},
		"multiple audits": func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits = append(p.Audits, p.Audits[0]) },
		"zero predecessor": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 0, 1
		},
		"overflow predecessor": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = ^uint64(0), 0
		},
		"version gap":         func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion++ },
		"missing original ID": func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.CanonicalEventID = "" },
		"event command alias": func(b *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.CanonicalEventID = identity.LifecycleEventID(b.CommandID)
		},
		"unencodable session ID":     func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "session-a" },
		"unencodable actor ID":       func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "actor-a" },
		"unencodable tenant ID":      func(b *identity.CommandBinding, _ *CommandPlan) { b.TenantID = "tenant-a" },
		"unencodable correlation ID": func(b *identity.CommandBinding, _ *CommandPlan) { b.CorrelationID = "correlation" },
		"capability":                 func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"issuance":                   func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance = &CapabilityIssuancePlan{} },
		"delivery":                   func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = &DeliveryPlan{} },
		"risk":                       func(_ *identity.CommandBinding, p *CommandPlan) { p.RiskEvidence = &RiskEvidencePlan{} },
		"counter":                    func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters = &CommandCounterPlan{} },
		"captcha":                    func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaEvidence = &CaptchaEvidencePlan{} },
		"captcha replay":             func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaReplayReservation = true },
		"captcha successor":          func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaConfigurationSuccessor = true },
		"OTP":                        func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
	} {
		t.Run(name, func(t *testing.T) {
			_, command, plan, _ := sessionRevokedStagingFixture(t)
			spec, _ := command.Feature()
			mutate(&spec.Binding, &plan)
			if validCanonicalSessionRevokedPlan(spec.Binding, plan) {
				t.Fatal("unsupported selected plan accepted")
			}
		})
	}
}

func TestCanonicalSessionRevokedCommandRejectsMissingWrongOrForeignSourceFields(t *testing.T) {
	for _, name := range []string{"lifecycle.event-id", "session.id", "session.version"} {
		for _, mutation := range []string{"missing", "wrong kind", "foreign value"} {
			t.Run(name+"/"+mutation, func(t *testing.T) {
				_, command, plan, _ := sessionRevokedStagingFixture(t)
				spec, _ := command.Feature()
				for i := range spec.Fields {
					if spec.Fields[i].Name != name {
						continue
					}
					if mutation == "missing" {
						spec.Fields = append(spec.Fields[:i], spec.Fields[i+1:]...)
						break
					}
					if name == "session.version" {
						if mutation == "wrong kind" {
							spec.Fields[i].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "7"}
						} else {
							spec.Fields[i].Value.Uint64++
						}
					} else if mutation == "wrong kind" {
						spec.Fields[i].Value = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}
					} else {
						spec.Fields[i].Value.Text = "BQUFBQUFBQUFBQUFBQUFBQ"
					}
				}
				changed, err := identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal("malformed field fixture rejected before selected boundary", err)
				}
				if canonicalLifecycleCommandMatches(changed, plan) {
					t.Fatal("wrong original source matched selected event")
				}
			})
		}
	}
}
