package postgres

import (
	"context"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Only this registered committed administrative profile may project the
// catalog's immutable bounded reason. The source is the original admitted
// command, never caller attributes or a reconstructed current request. Legacy
// explicit commands without the field keep their existing canonical audit.
func adminPasswordSetSuccessAudit(ctx context.Context, p *admittedKernelPlan, command identity.Command, now time.Time) ([]audit.Record, bool, error) {
	op := identity.AdminPasswordSetOperation()
	if p == nil || p.feature == nil || p.feature.Operation != op {
		return nil, false, nil
	}
	spec, ok := command.AdminPasswordSetFeature()
	if !ok || spec.Binding != p.binding {
		return nil, true, invalidAudit()
	}
	reason, present, err := selectedAdminPasswordSetCommandReason(p.contributors, p.feature, command)
	if err != nil {
		return nil, true, err
	}
	if !present {
		return nil, false, nil
	}
	if p.binding.ActorKind != authorization.SubjectUser || p.subjectType != "credential" || p.lifecycle == nil || p.lifecycle.EventType != "password.changed.v1" || len(p.audits) != 1 || p.audits[0].EventType != op.OperationID || p.audits[0].RetentionClass != "protected" {
		return nil, true, invalidAudit()
	}
	b := p.binding
	return buildAdminPasswordSetSuccessAudit(ctx, b, *p.lifecycle, now, reason)
}

func adminPasswordSetCommandReason(command identity.Command) (string, bool, error) {
	spec, ok := command.AdminPasswordSetFeature()
	if !ok {
		return "", false, invalidAudit()
	}
	var reason, disposition string
	var hasReason, hasForce, hasDisposition bool
	for _, field := range spec.Fields {
		switch field.Name {
		case "admin.reason":
			if hasReason || field.Value.Kind != identity.FeatureText {
				return "", true, invalidAudit()
			}
			reason, hasReason = field.Value.Text, true
		case "admin.force-change":
			if hasForce || field.Value.Kind != identity.FeatureBool || field.Value.Bool {
				return "", true, invalidAudit()
			}
			hasForce = true
		case "admin.session-disposition":
			if hasDisposition || field.Value.Kind != identity.FeatureText {
				return "", true, invalidAudit()
			}
			disposition, hasDisposition = field.Value.Text, true
		}
	}
	if !hasReason && !hasForce && !hasDisposition {
		return "", false, nil
	}
	if !hasReason || !hasForce || !hasDisposition || len(reason) == 0 || len(reason) > 1024 || !utf8.ValidString(reason) || disposition != "revoke-all" {
		return "", true, invalidAudit()
	}
	return reason, true, nil
}

func buildAdminPasswordSetSuccessAudit(ctx context.Context, b identity.CommandBinding, lifecycle LifecyclePlan, now time.Time, reason string) ([]audit.Record, bool, error) {
	attributes := map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "retention.class": "protected", "aggregate.type": "credential", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10), "admin.reason": AuditFreeTextReference}
	builder, err := audit.NewBuilder(audit.BuilderConfig{Limits: securityAuditLimits(), IDGenerator: func() (string, error) { id, err := identity.NewSubjectID(); return string(id), err }})
	if err != nil {
		return nil, true, invalidAudit()
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: identity.AdminPasswordSetOperation().OperationID, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "credential", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: attributes})
	if err != nil {
		return nil, true, invalidAudit()
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true, AllowedAttributes: []string{"identity.profile", "command.id", "retention.class", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version", "admin.reason"}})
	if err != nil {
		return nil, true, invalidAudit()
	}
	record, err = redactor.Redact(ctx, record)
	if err != nil {
		return nil, true, readFailure(ctx, err)
	}
	return []audit.Record{record}, true, nil
}

func validAdminPasswordSetAuditAttribute(r audit.Record, subject, reason string) bool {
	if r.Action() == passwordCompromiseAuditAction {
		// The operator's compromise reason travels only as the free-text
		// reference; its text is stored beside the record and erasable.
		return r.Outcome() == audit.OutcomeSucceeded && subject == "credential" && r.Subject().Type() == subject && r.Attributes()["retention.class"] == "protected" && reason == AuditFreeTextReference
	}
	return r.Action() == identity.AdminPasswordSetOperation().OperationID && r.Outcome() == audit.OutcomeSucceeded && r.ReasonCode() == "completed" && subject == "credential" && r.Subject().Type() == subject && r.Attributes()["retention.class"] == "protected" && len(reason) > 0 && len(reason) <= 1024 && utf8.ValidString(reason)
}

// passwordCompromiseAuditAction is the native password compromise owner's
// security-event audit action, which carries the operator's reason as free
// text.
const passwordCompromiseAuditAction = "identity.password.mark_compromised"

// withPasswordCompromiseReasonReference adds the admin.reason free-text
// reference to a native password compromise's success audit attributes when
// command carries an operator reason and the composition stores audit free
// text; the reason itself is staged beside the record, never in it. Without
// a free-text contributor or a reason the attributes are unchanged. A
// command that carries a reason the kernel cannot stage fails closed.
func withPasswordCompromiseReasonReference(w Work, command identity.Command, declared map[string]string) (map[string]string, error) {
	if w.state == nil || w.state.feature == nil || w.state.feature.Operation.OperationID != identity.PasswordCompromiseOperationID || !workHasAuditFreeTextContributor(w) {
		return declared, nil
	}
	spec, ok := command.Feature()
	if !ok {
		return nil, invalidAudit()
	}
	carried := false
	for _, field := range spec.Fields {
		carried = carried || field.Name == "admin.reason"
	}
	if !carried {
		return declared, nil
	}
	if _, ok := stagedAdminPasswordSetReason(w); !ok {
		return nil, invalidAudit()
	}
	out := make(map[string]string, len(declared)+1)
	for key, value := range declared {
		out[key] = value
	}
	out["admin.reason"] = AuditFreeTextReference
	return out, nil
}

// passwordCompromiseCommandReason returns the operator reason bound into a
// native password compromise command: exactly one admin.reason text field
// of 1..1024 valid UTF-8 bytes.
func passwordCompromiseCommandReason(w Work) (string, bool) {
	native := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	if w.state.feature.Operation.OperationID != identity.PasswordCompromiseOperationID || w.state.feature.Contributor != native {
		return "", false
	}
	if w.state.auditReasonCommand == nil {
		return "", false
	}
	spec, ok := w.state.auditReasonCommand.Feature()
	if !ok || spec.Binding != w.state.binding || spec.Operation != w.state.feature.Operation {
		return "", false
	}
	var reason string
	var found bool
	for _, field := range spec.Fields {
		if field.Name != "admin.reason" {
			continue
		}
		if found || field.Value.Kind != identity.FeatureText {
			return "", false
		}
		reason, found = field.Value.Text, true
	}
	return reason, found && len(reason) > 0 && len(reason) <= 1024 && utf8.ValidString(reason)
}

// validAdminPasswordSetStagedReason admits only the free-text reference, for
// a command that carries a reason, in a composition whose audit contributor
// stores free text beside the record.
func validAdminPasswordSetStagedReason(w Work, reference string) bool {
	if reference != AuditFreeTextReference || !workHasAuditFreeTextContributor(w) {
		return false
	}
	_, ok := stagedAdminPasswordSetReason(w)
	return ok
}

// stagedAdminPasswordSetReason returns the original command's operator
// reason: the administrator password set's, or the native password
// compromise's.
func stagedAdminPasswordSetReason(w Work) (string, bool) {
	if w.state == nil || w.state.feature == nil {
		return "", false
	}
	if w.state.feature.Operation != identity.AdminPasswordSetOperation() {
		return passwordCompromiseCommandReason(w)
	}
	if w.state.counterCommand == nil {
		return "", false
	}
	command := *w.state.counterCommand
	spec, ok := command.AdminPasswordSetFeature()
	if !ok || spec.Binding != w.state.binding {
		return "", false
	}
	var entries []registeredContributor
	if w.state.registry != nil {
		entries = w.state.registry.entries
	}
	original, present, err := selectedAdminPasswordSetCommandReason(entries, w.state.feature, command)
	return original, err == nil && present
}

// stagedAuditFreeText returns the text for each free-text reference the
// record carries. A reference without its original text fails closed.
func stagedAuditFreeText(w Work, record audit.Record) ([]AuditFreeText, error) {
	var free []AuditFreeText
	for _, key := range auditFreeTextKeys {
		if record.Attributes()[key] != AuditFreeTextReference {
			continue
		}
		reason, ok := stagedAdminPasswordSetReason(w)
		if key != "admin.reason" || !ok || !workHasAuditFreeTextContributor(w) {
			return nil, invalidAudit()
		}
		free = append(free, AuditFreeText{Key: key, SubjectID: w.state.binding.UserID, Text: reason})
	}
	return free, nil
}
