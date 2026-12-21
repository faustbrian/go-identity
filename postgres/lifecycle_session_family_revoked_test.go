package postgres

import (
	"bytes"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type sessionFamilyRevokedPlanOutbox struct {
	siteRecoveryPlanPhases
	schema identity.LifecycleEventSchemaV1
}

func (c *sessionFamilyRevokedPlanOutbox) CanonicalSessionFamilyRevokedLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return c.schema
}

func sessionFamilyRevokedStagingFixture(t *testing.T) (Work, identity.Command, CommandPlan, time.Time) {
	t.Helper()
	w, record, auditPlan := auditFixture(t)
	reg := FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-family", SchemaID: "session-family-revoke-canonical", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1},
	}
	b := w.state.binding
	b.TenantID, b.UserID, b.ActorID = "AgICAgICAgICAgICAgICAg", "AwMDAwMDAwMDAwMDAwMDAw", "BQUFBQUFBQUFBQUFBQUFBQ"
	b.ActorKind = authorization.SubjectServiceAccount
	b.RecordID, b.CorrelationID = "BAQEBAQEBAQEBAQEBAQEBA", string(b.CommandID)
	b.OperationID, b.SchemaID, b.SchemaVersion = reg.Operation.OperationID, reg.Operation.SchemaID, 1
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: reg.Operation, Fields: []identity.FeatureField{
		{Name: "expected.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
		{Name: "lifecycle.event-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(event)}},
		{Name: "replay.lookup.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
		{Name: "replay.lookup.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Repeat([]byte{1}, 32)}},
		{Name: "replay.rotation-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "BgYGBgYGBgYGBgYGBgYGBg"}},
		{Name: "replay.source.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Repeat([]byte{2}, 32)}},
		{Name: "replay.expires-at", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "2026-12-22T00:00:00.000000000Z"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	w.state.binding, w.state.feature, w.state.subjectType = b, &reg, "session_family"
	w.state.featureReceipt = &identity.FeatureReceipt{Operation: reg.Operation, BeforeVersion: 7, AfterVersion: 8}
	w.state.featureCommitCommand = &command
	record = changedAudit(t, record, func(in *audit.RecordInput) {
		in.Action, in.Subject.Type, in.Subject.ID = "identity.session.revoke", "session_family", b.RecordID
		in.Actor.Kind, in.Actor.ID = audit.ActorService, string(b.ActorID)
		in.Context.TenantID, in.Context.CorrelationID = string(b.TenantID), b.CorrelationID
		in.Attributes["aggregate.type"], in.Attributes["aggregate.id"] = "session_family", b.RecordID
		in.Attributes["aggregate.before_version"], in.Attributes["aggregate.after_version"] = "7", "8"
		in.Attributes["retention.class"] = "protected"
	}, "", true)
	auditPlan.EventType, auditPlan.RetentionClass = record.Action(), "protected"
	auditPlan.BindingDigest, err = FeatureAuditBindingDigest(b, reg.Operation, "session_family", record)
	if err != nil {
		t.Fatal(err)
	}
	if err := bindAuditPlans(w, []AuditPlan{auditPlan}); err != nil {
		t.Fatal(err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	life := LifecyclePlan{EventType: "session_family.revoked.v1", BeforeVersion: 7, AfterVersion: 8, CanonicalEventID: event}
	return w, command, CommandPlan{Feature: &reg, SubjectType: "session_family", Lifecycle: &life, Audits: []AuditPlan{auditPlan}}, time.Date(2026, 12, 21, 0, 0, 0, 123000, time.UTC)
}

func sessionFamilyRevokedPlanFixture(t *testing.T, schema identity.LifecycleEventSchemaV1) (*Coordinator, identity.Command, CommandPlan) {
	t.Helper()
	c, _, _ := featurePlanFixture(t)
	w, command, plan, _ := sessionFamilyRevokedStagingFixture(t)
	reg := *w.state.feature
	owner := &siteFeaturePlanProbe{featureRegistryContributor{descriptor: reg.Contributor, operations: []identity.FeatureOperation{reg.Operation}}}
	legacy := siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[2].descriptor}}
	var outbox Contributor = &legacy
	if schema != "" {
		outbox = &sessionFamilyRevokedPlanOutbox{siteRecoveryPlanPhases: legacy, schema: schema}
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

func TestCanonicalSessionFamilyRevokedCommandMatchesOriginalEvent(t *testing.T) {
	_, command, plan, _ := sessionFamilyRevokedStagingFixture(t)
	if !canonicalLifecycleCommandMatches(command, plan) {
		t.Fatal("original guarded family event is not bound to retained plan")
	}
}

func TestCanonicalSessionFamilyRevokedPlanRetainsOriginalEventAndRejectsLegacyOutbox(t *testing.T) {
	c, command, plan := sessionFamilyRevokedPlanFixture(t, "session_family.revoked.v1")
	spec, _ := command.Feature()
	prepared, err := c.PrepareCommandPlan(spec.Binding, command, plan)
	if err != nil {
		t.Fatal("exact native family and canonical outbox not admitted", err)
	}
	wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, wire)
	if err != nil || parsed.Lifecycle == nil || *parsed.Lifecycle != *plan.Lifecycle || parsed.Feature == nil || *parsed.Feature != *plan.Feature {
		t.Fatal("retained family declaration changed", err)
	}
	for _, schema := range []identity.LifecycleEventSchemaV1{"", "session.revoked.v1", identity.LifecycleIdentityCreatedV1} {
		legacy, original, originalPlan := sessionFamilyRevokedPlanFixture(t, schema)
		if _, err := legacy.PrepareCommandPlan(spec.Binding, original, originalPlan); err == nil {
			t.Fatal("family silently fell back to unsupported outbox", schema)
		}
	}
	plan.Lifecycle.CanonicalEventID = ""
	if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
		t.Fatal("selected family downgraded to scalar-only publication")
	}
}

func TestCanonicalSessionFamilyRevokedStagesOriginalFamilyReceipt(t *testing.T) {
	w, command, plan, occurredAt := sessionFamilyRevokedStagingFixture(t)
	before, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if err := bindLifecyclePlan(w, plan.Lifecycle); err != nil {
		t.Fatal(err)
	}
	if err := w.StageLifecycle(0, occurredAt); err != nil {
		t.Fatal("family receipt did not stage canonical event", err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		t.Fatal("family event missing", err)
	}
	event, b := events[0], w.state.binding
	if event.ID != lifecycleEventID(b.CommandID, 0) || event.CommandID != b.CommandID || event.TenantID != b.TenantID || event.UserID != b.UserID || event.OperationID != b.OperationID || event.SubjectType != "session_family" || event.SubjectID != b.RecordID || event.BeforeVersion != 7 || event.AfterVersion != 8 || event.OccurredAt != occurredAt {
		t.Fatal("canonical family projection changed original scalar event")
	}
	spec := event.CanonicalEnvelope.Record()
	if !event.CanonicalEnvelope.Valid() || spec.EventID != plan.Lifecycle.CanonicalEventID || spec.CommandID != b.CommandID || spec.TenantID != b.TenantID || spec.AggregateID != identity.SubjectID(b.RecordID) || spec.AggregateKind != identity.LifecycleAggregateSessionFamilyV1 || spec.AggregateVersion != 8 || spec.SessionFamilyRevoked.BeforeVersion != 7 || spec.SessionRevoked != (identity.LifecycleSessionRevokedPayloadV1{}) || spec.Schema != identity.LifecycleSessionFamilyRevokedV1 || spec.SchemaMajor != 1 || spec.OccurredAtMicroseconds != occurredAt.UnixMicro() || spec.PolicyVersion != b.PolicyVersion || spec.Actor.ID != identity.SubjectID(b.ActorID) || spec.Actor.Kind != authorization.SubjectServiceAccount || spec.CorrelationID != identity.CommandID(b.CorrelationID) {
		t.Fatal("family envelope lost original actor, event or transition")
	}
	after, err := prepareClaim(*w.state.featureCommitCommand, [32]byte{1})
	if err != nil || !bytes.Equal(before.canonical, after.canonical) {
		t.Fatal("staging changed original replay source or expiry", err)
	}
	if w.state.featureReceipt.BeforeVersion != 7 || w.state.featureReceipt.AfterVersion != 8 {
		t.Fatal("staging changed native family receipt")
	}
}

func TestCanonicalSessionFamilyRevokedUsesOriginalCommandFingerprint(t *testing.T) {
	_, command, _, _ := sessionFamilyRevokedStagingFixture(t)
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
	if err != nil || !bytes.Equal(first.canonical, second.canonical) {
		t.Fatal("exact family replay changed original fingerprint", err)
	}
	for i := range spec.Fields {
		if spec.Fields[i].Name == "lifecycle.event-id" {
			spec.Fields[i].Value.Text = "BwcHBwcHBwcHBwcHBwcHBw"
		}
	}
	changed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	third, err := prepareClaim(changed, [32]byte{1})
	if err != nil || bytes.Equal(first.canonical, third.canonical) || claimFingerprint([32]byte{1}, first.canonical) == claimFingerprint([32]byte{1}, third.canonical) {
		t.Fatal("changed family event reused original command fingerprint", err)
	}
}

func TestCanonicalSessionFamilyRevokedRejectsMismatchedSourceAndReceipts(t *testing.T) {
	for name, mutate := range map[string]func(Work, *identity.Command, *CommandPlan){
		"missing receipt": func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureReceipt = nil },
		"wrong receipt operation": func(w Work, _ *identity.Command, _ *CommandPlan) {
			w.state.featureReceipt.Operation.SchemaID = "session-family-revoke"
		},
		"wrong receipt predecessor": func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureReceipt.BeforeVersion++ },
		"wrong receipt successor":   func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureReceipt.AfterVersion++ },
		"missing retained command":  func(w Work, _ *identity.Command, _ *CommandPlan) { w.state.featureCommitCommand = nil },
		"wrong retained tenant": func(w Work, command *identity.Command, _ *CommandPlan) {
			spec, _ := command.Feature()
			spec.Binding.TenantID = "BwcHBwcHBwcHBwcHBwcHBw"
			*command, _ = identity.NewFeatureCommand(spec)
			w.state.featureCommitCommand = command
		},
		"wrong retained version": func(w Work, command *identity.Command, _ *CommandPlan) {
			spec, _ := command.Feature()
			for i := range spec.Fields {
				if spec.Fields[i].Name == "expected.version" {
					spec.Fields[i].Value.Uint64++
				}
			}
			*command, _ = identity.NewFeatureCommand(spec)
			w.state.featureCommitCommand = command
		},
		"wrong selected event": func(_ Work, _ *identity.Command, p *CommandPlan) {
			p.Lifecycle.CanonicalEventID = "BwcHBwcHBwcHBwcHBwcHBw"
		},
		"missing selected event": func(_ Work, _ *identity.Command, p *CommandPlan) { p.Lifecycle.CanonicalEventID = "" },
		"single-session event":   func(_ Work, _ *identity.Command, p *CommandPlan) { p.Lifecycle.EventType = "session.revoked.v1" },
		"wrong index":            func(_ Work, _ *identity.Command, p *CommandPlan) { p.Lifecycle.EventIndex = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			w, command, plan, at := sessionFamilyRevokedStagingFixture(t)
			mutate(w, &command, &plan)
			if err := bindLifecyclePlan(w, plan.Lifecycle); err != nil {
				return
			}
			if err := w.StageLifecycle(plan.Lifecycle.EventIndex, at); err == nil {
				t.Fatal("mismatched family evidence staged selected event")
			}
			if records, err := w.StagedLifecycle(); err == nil || records != nil {
				t.Fatal("failed staging left a usable family event")
			}
		})
	}
}

func TestCanonicalSessionFamilyRevokedRequiresOriginalSourceFinalCheck(t *testing.T) {
	c, command, plan := sessionFamilyRevokedPlanFixture(t, "session_family.revoked.v1")
	phase, ok := c.registry.state.entries[3].contributor.(FeatureExecutionContributor)
	if !ok {
		t.Fatal("fixture has no native phase")
	}
	if err := validateFeatureCommand(&sessionRevokedNoFinalPhase{phase}, command, plan); err == nil {
		t.Fatal("selected family admitted without native final source/expiry check")
	}
}

func TestCanonicalSessionFamilyRevokedRejectsChangedSourceSelection(t *testing.T) {
	for _, name := range []string{"lifecycle.event-id", "expected.version"} {
		for _, mutation := range []string{"missing", "wrong kind", "foreign value"} {
			t.Run(name+"/"+mutation, func(t *testing.T) {
				_, command, plan, _ := sessionFamilyRevokedStagingFixture(t)
				spec, _ := command.Feature()
				for i := range spec.Fields {
					if spec.Fields[i].Name != name {
						continue
					}
					if mutation == "missing" {
						spec.Fields = append(spec.Fields[:i], spec.Fields[i+1:]...)
						break
					}
					if name == "expected.version" {
						if mutation == "wrong kind" {
							spec.Fields[i].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "7"}
						} else {
							spec.Fields[i].Value.Uint64++
						}
					} else if mutation == "wrong kind" {
						spec.Fields[i].Value = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}
					} else {
						spec.Fields[i].Value.Text = "BwcHBwcHBwcHBwcHBwcHBw"
					}
				}
				changed, err := identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal(err)
				}
				if canonicalLifecycleCommandMatches(changed, plan) {
					t.Fatal("changed family source matched selected event")
				}
			})
		}
	}
	_, command, plan, _ := sessionFamilyRevokedStagingFixture(t)
	spec, _ := command.Feature()
	spec.Binding.ActorKind = authorization.SubjectUser
	changed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if canonicalLifecycleCommandMatches(changed, plan) {
		t.Fatal("family profile admitted a non-service replay actor")
	}
}

func TestCanonicalSessionFamilyRevokedPlanRejectsUnsupportedProfiles(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"legacy schema": func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaID = "session-family-revoke"
			p.Feature.Operation.SchemaID = b.SchemaID
		},
		"foreign contributor": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.session.other"
		},
		"single-session subject": func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "session" },
		"single-session event":   func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "session.revoked.v1" },
		"non-service actor":      func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectUser },
		"other audit": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Audits[0].EventType = "identity.session.revoke-all"
		},
		"unprotected audit": func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].RetentionClass = "standard" },
		"optional audit":    func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].Required = false },
		"multiple audits":   func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits = append(p.Audits, p.Audits[0]) },
		"zero predecessor": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 0, 1
		},
		"overflow predecessor": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = ^uint64(0), 0
		},
		"version gap":   func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion++ },
		"missing event": func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.CanonicalEventID = "" },
		"event command alias": func(b *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.CanonicalEventID = identity.LifecycleEventID(b.CommandID)
		},
		"unencodable family":      func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "family-a" },
		"unencodable actor":       func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "actor-a" },
		"unencodable tenant":      func(b *identity.CommandBinding, _ *CommandPlan) { b.TenantID = "tenant-a" },
		"unencodable correlation": func(b *identity.CommandBinding, _ *CommandPlan) { b.CorrelationID = "correlation-a" },
		"capability":              func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"issuance":                func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance = &CapabilityIssuancePlan{} },
		"delivery":                func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = &DeliveryPlan{} },
		"risk":                    func(_ *identity.CommandBinding, p *CommandPlan) { p.RiskEvidence = &RiskEvidencePlan{} },
		"counters":                func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters = &CommandCounterPlan{} },
		"captcha":                 func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaEvidence = &CaptchaEvidencePlan{} },
		"captcha replay":          func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaReplayReservation = true },
		"captcha successor":       func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaConfigurationSuccessor = true },
		"OTP":                     func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
	} {
		t.Run(name, func(t *testing.T) {
			_, command, plan, _ := sessionFamilyRevokedStagingFixture(t)
			spec, _ := command.Feature()
			mutate(&spec.Binding, &plan)
			if validCanonicalSessionFamilyRevokedPlan(spec.Binding, plan) {
				t.Fatal("unsupported family plan admitted")
			}
		})
	}
}

func TestCanonicalSessionFamilyRevokedKeepsLegacyScalarStaging(t *testing.T) {
	w, _, plan, at := sessionFamilyRevokedStagingFixture(t)
	w.state.binding.SchemaID = "session-family-revoke"
	w.state.feature.Operation.SchemaID = "session-family-revoke"
	w.state.featureReceipt.Operation.SchemaID = "session-family-revoke"
	plan.Lifecycle.CanonicalEventID = ""
	if err := bindLifecyclePlan(w, plan.Lifecycle); err != nil {
		t.Fatal(err)
	}
	if err := w.StageLifecycle(0, at); err != nil {
		t.Fatal("legacy family scalar event changed", err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 || events[0].CanonicalEnvelope.Valid() || events[0].EventType != "session_family.revoked.v1" || events[0].SubjectType != "session_family" || events[0].BeforeVersion != 7 || events[0].AfterVersion != 8 {
		t.Fatal("legacy family event or version changed", err)
	}
}
