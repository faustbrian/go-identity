package postgres

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// attributeFeatureParticipant declares extra audit attributes for its
// registered operations.
type attributeFeatureParticipant struct {
	scopeFeatureParticipant
	attrs []FeatureAuditAttribute
}

func (p *attributeFeatureParticipant) FeatureAuditAttributes(identity.FeatureOperation) []FeatureAuditAttribute {
	return p.attrs
}

// The registry freezes a valid declaration and refuses one that could
// shadow the kernel's fixed attributes, collide, overflow or carry an
// unknown value syntax.
func TestFeatureAuditAttributeDeclarationIsFrozenAndBounded(t *testing.T) {
	_, command, _ := featurePlanFixture(t)
	spec, _ := command.Feature()
	valid := []FeatureAuditAttribute{{Key: "deletion.plan_actor", Field: "deletion-plan-actor", Kind: FeatureAuditSafeID, Required: true}, {Key: "deletion.plan_command", Field: "deletion-plan-command", Kind: FeatureAuditCommandID}}
	owner := &attributeFeatureParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}, valid}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal("valid declaration refused", err)
	}
	owner.attrs[0].Key = "changed.after"
	if got := registry.state.featureAuditAttributes[featureKey(spec.Operation)]; len(got) != 2 || got[0].Key != "deletion.plan_actor" {
		t.Fatal("declaration not frozen at composition", got)
	}
	nine := make([]FeatureAuditAttribute, 9)
	for i := range nine {
		nine[i] = FeatureAuditAttribute{Key: "extra.k" + string(rune('a'+i)), Field: "f" + string(rune('a'+i)), Kind: FeatureAuditSafeID}
	}
	for name, attrs := range map[string][]FeatureAuditAttribute{
		"reserved namespace": {{Key: "aggregate.owner", Field: "f", Kind: FeatureAuditSafeID}},
		"kernel namespace":   {{Key: "identity.profile", Field: "f", Kind: FeatureAuditSafeID}},
		"admin namespace":    {{Key: "admin.reason", Field: "f", Kind: FeatureAuditSafeID}},
		"undotted":           {{Key: "planactor", Field: "f", Kind: FeatureAuditSafeID}},
		"upper case":         {{Key: "deletion.Plan", Field: "f", Kind: FeatureAuditSafeID}},
		"three parts":        {{Key: "deletion.plan.actor", Field: "f", Kind: FeatureAuditSafeID}},
		"no field":           {{Key: "deletion.plan_actor", Kind: FeatureAuditSafeID}},
		"unknown kind":       {{Key: "deletion.plan_actor", Field: "f"}},
		"duplicate key":      {{Key: "deletion.a", Field: "f", Kind: FeatureAuditSafeID}, {Key: "deletion.a", Field: "g", Kind: FeatureAuditSafeID}},
		"duplicate field":    {{Key: "deletion.a", Field: "f", Kind: FeatureAuditSafeID}, {Key: "deletion.b", Field: "f", Kind: FeatureAuditSafeID}},
		"too many":           nine,
	} {
		bad := &attributeFeatureParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}, attrs}
		if _, err := NewContributorRegistry([]Contributor{bad}); err == nil {
			t.Fatal(name, "declaration admitted")
		}
	}
}

// withAuditAttributes rebuilds record with extra attributes, built and
// redacted as a feature contributor would, allowing exactly its keys.
func withAuditAttributes(t *testing.T, record audit.Record, extra map[string]string) audit.Record {
	t.Helper()
	attrs := record.Attributes()
	allowed := make([]string, 0, len(attrs)+len(extra))
	for k := range attrs {
		allowed = append(allowed, k)
	}
	for k, v := range extra {
		attrs[k] = v
		allowed = append(allowed, k)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{Limits: securityAuditLimits(), IDGenerator: func() (string, error) { id, e := identity.NewSubjectID(); return string(id), e }})
	if err != nil {
		t.Fatal(err)
	}
	actor, subject, c, policy := record.Actor(), record.Subject(), record.Context(), record.Policy()
	changes := record.Changes()
	rebuilt, err := builder.Build(audit.RecordInput{OccurredAt: record.OccurredAt(), Action: record.Action(), Outcome: record.Outcome(), ReasonCode: record.ReasonCode(),
		Actor: audit.ActorInput{Kind: actor.Kind(), ID: actor.ID()}, Subject: audit.SubjectInput{Type: subject.Type(), ID: subject.ID()},
		Context: audit.ContextInput{TenantID: c.TenantID(), CorrelationID: c.CorrelationID(), CausationID: c.CausationID()}, Policy: policy,
		Changes: audit.ChangeSetInput{NoChange: changes.NoChange(), Redacted: changes.Redacted()}, Attributes: attrs})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true, AllowedAttributes: allowed})
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err = redactor.Redact(t.Context(), rebuilt)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

// A declared attribute stages only when it equals the original command's
// field; an undeclared key, a mismatch, a value outside its syntax or a
// missing Required attribute poisons the Work. A feature that declares
// nothing keeps its records byte for byte.
func TestFeatureAuditAttributeValuesEqualTheOriginalCommand(t *testing.T) {
	const planCommand = "AQEBAQEBAQEBAQEBAQEBAQ"
	declared := []FeatureAuditAttribute{{Key: "invitation.source_command", Field: "invitation.source-command", Kind: FeatureAuditCommandID, Required: true}}
	stage := func(t *testing.T, fieldValue string, attrs []FeatureAuditAttribute, extra map[string]string) error {
		t.Helper()
		w, _ := invitationInvocationFixture(t, 9)
		spec, _ := w.state.featureApplyCommand.Feature()
		if fieldValue != "" {
			spec.Fields = append(spec.Fields, identity.FeatureField{Name: "invitation.source-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: fieldValue}})
			command := featureCodecCommand(t, spec)
			w.state.featureApplyCommand = &command
		}
		w.state.registry = &contributorRegistryState{featureAuditAttributes: map[featureOperationKey][]FeatureAuditAttribute{}}
		if len(attrs) != 0 {
			w.state.registry.featureAuditAttributes[featureKey(w.state.feature.Operation)] = attrs
		}
		p := w.state.execution.reservation.plan
		_, declaration := organizationInvitationPlanFixture(t)
		p.audits = declaration.Audits
		now := time.Now().UTC().Truncate(time.Microsecond)
		record, err := securityMutationAudit(t.Context(), w.state.binding, 9, 10, now, "committed", declaration.Audits[0].EventType, "invitation", w.state.binding.RecordID, "protected", true)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := audit.CanonicalJSON(record)
		if err != nil {
			t.Fatal(err)
		}
		if len(extra) != 0 {
			record = withAuditAttributes(t, record, extra)
		} else if again, _ := audit.CanonicalJSON(record); string(again) != string(plain) {
			t.Fatal("canonical record changed without declarations")
		}
		p.audits[0].BindingDigest, err = FeatureAuditBindingDigest(w.state.binding, p.feature.Operation, "invitation", record)
		if err != nil {
			t.Fatal(err)
		}
		if err := bindAuditPlans(w, p.audits); err != nil {
			t.Fatal(err)
		}
		return w.StageAudit(0, record)
	}
	if err := stage(t, planCommand, declared, map[string]string{"invitation.source_command": planCommand}); err != nil {
		t.Fatal("exact declared attribute refused", err)
	}
	if err := stage(t, "", nil, nil); err != nil {
		t.Fatal("undeclared feature record refused", err)
	}
	if err := stage(t, "", declared, nil); err != nil {
		t.Fatal("absent field with absent attribute refused", err)
	}
	optional := []FeatureAuditAttribute{{Key: "invitation.source_command", Field: "invitation.source-command", Kind: FeatureAuditCommandID}}
	if err := stage(t, planCommand, optional, nil); err != nil {
		t.Fatal("optional attribute omitted refused", err)
	}
	for name, c := range map[string]struct {
		field string
		attrs []FeatureAuditAttribute
		extra map[string]string
	}{
		"undeclared key":         {planCommand, nil, map[string]string{"invitation.source_command": planCommand}},
		"other undeclared key":   {planCommand, declared, map[string]string{"invitation.source_command": planCommand, "invitation.other": "x"}},
		"mismatch":               {planCommand, declared, map[string]string{"invitation.source_command": "AgICAgICAgICAgICAgICAg"}},
		"missing required":       {planCommand, declared, nil},
		"present without field":  {"", declared, map[string]string{"invitation.source_command": planCommand}},
		"outside its syntax":     {"not-a-command", declared, map[string]string{"invitation.source_command": "not-a-command"}},
		"safe id with free text": {"two words", []FeatureAuditAttribute{{Key: "invitation.note", Field: "invitation.source-command", Kind: FeatureAuditSafeID}}, map[string]string{"invitation.note": "two words"}},
	} {
		if err := stage(t, c.field, c.attrs, c.extra); err == nil {
			t.Fatal(name, "staged")
		}
	}
}

// Every namespace the fixed attribute switch admits is reserved, so a
// declaration can never shadow or alias a kernel attribute. A new fixed key
// in a new namespace fails here until that namespace is reserved too.
func TestFeatureAuditAttributeReservedNamespacesCoverTheFixedSwitch(t *testing.T) {
	source, err := os.ReadFile("work_audit.go")
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(source, []byte("func validFeatureSecurityAuditRecord("))
	end := bytes.Index(source[start:], []byte("\n}\n"))
	if start < 0 || end < 0 {
		t.Fatal("fixed attribute switch not found")
	}
	body := source[start : start+end]
	keys := regexp.MustCompile(`case ("[a-z0-9_.]+"(?:, "[a-z0-9_.]+")*):`).FindAllSubmatch(body, -1)
	if len(keys) < 5 {
		t.Fatal("fixed attribute keys not found", len(keys))
	}
	reserved := make(map[string]bool, len(reservedAuditNamespaces))
	for _, n := range reservedAuditNamespaces {
		reserved[n] = true
	}
	for _, match := range keys {
		for _, quoted := range strings.Split(string(match[1]), ", ") {
			key := strings.Trim(quoted, `"`)
			namespace, _, _ := strings.Cut(key, ".")
			if !reserved[namespace] {
				t.Fatal("fixed attribute namespace is not reserved", key)
			}
		}
	}
}

// Kernel-composed abort and denial audits of a declaring operation carry no
// declared attribute and stay valid under the fixed attribute set: the
// declaration binds only the records the contributor stages.
func TestFeatureAuditAttributeLeavesKernelDenialAuditsUnchanged(t *testing.T) {
	w, _ := invitationInvocationFixture(t, 9)
	declared := []FeatureAuditAttribute{{Key: "invitation.source_command", Field: "invitation.source-command", Kind: FeatureAuditCommandID, Required: true}}
	p := w.state.execution.reservation.plan
	_, declaration := organizationInvitationPlanFixture(t)
	p.audits, p.subjectType = declaration.Audits, "invitation"
	p.registry = &contributorRegistryState{featureAuditAttributes: map[featureOperationKey][]FeatureAuditAttribute{featureKey(p.feature.Operation): declared}}
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, class := range []string{"denied", "conflict", "dependency-failure"} {
		records, err := featureMutationAudits(t.Context(), p, now, class)
		if err != nil || len(records) != len(p.audits) {
			t.Fatal(class, "kernel denial audit not composed for a declaring operation", err)
		}
		for _, r := range records {
			if _, present := r.Attributes()["invitation.source_command"]; present || !validSecurityAuditRecord(r, "invitation") {
				t.Fatal(class, "kernel denial audit changed by the declaration")
			}
		}
	}
}
