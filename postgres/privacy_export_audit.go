package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

const (
	privacyExportRequestOperation   = "identity.privacy-export.request"
	privacyExportRequestAuditAction = "identity.privacy_export.request"
	privacyExportAuditSubject       = "privacy_export"
)

func privacyExportAuditScope(binding identity.CommandBinding) ([32]byte, error) {
	probe := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Microsecond}
	if binding.OperationID != privacyExportRequestOperation || probe.Validate() != nil {
		return [32]byte{}, invalidAudit()
	}
	// This is the stable reservation subject, not the export chosen later
	// under the identity lock. The Work checks the realized target separately.
	return securityAuditScopeDigest(binding, nil, "user", string(binding.UserID), audit.ActorHuman, "identity-privacy-export-audit-binding-v1"), nil
}

func positivePrivacyAuditVersion(value string) bool {
	version, err := strconv.ParseUint(value, 10, 64)
	return err == nil && version != 0 && strconv.FormatUint(version, 10) == value
}

func privacyExportAuditBindingDigest(binding identity.CommandBinding, record audit.Record) ([32]byte, error) {
	if record.Action() != privacyExportRequestAuditAction || !validSecurityAuditRecord(record, privacyExportAuditSubject) {
		return [32]byte{}, invalidAudit()
	}
	attrs := record.Attributes()
	if len(attrs) != 9 || record.Subject().Type() != privacyExportAuditSubject || record.Outcome() != audit.OutcomeSucceeded || !record.Changes().Redacted() || attrs["retention.class"] != "protected" ||
		attrs["aggregate.before_version"] != "0" || attrs["aggregate.after_version"] != "1" || !positivePrivacyAuditVersion(attrs["privacy.epoch"]) || attrs["privacy.watermark_version"] != "1" {
		return [32]byte{}, invalidAudit()
	}
	target := record.Subject().ID()
	if _, err := identity.ParsePrivacyExportJobID(target); err != nil {
		return [32]byte{}, invalidAudit()
	}
	if _, err := securityAuditBindingDigest(binding, nil, privacyExportAuditSubject, target, record); err != nil {
		return [32]byte{}, err
	}
	return privacyExportAuditScope(binding)
}

func privacyExportAuditSnapshot(w Work) (identity.PrivacyExportSnapshotRecordV1, bool) {
	var zero identity.PrivacyExportSnapshotRecordV1
	if w.state == nil || w.state.feature != nil || w.state.binding.OperationID != privacyExportRequestOperation {
		return zero, false
	}
	a, p, r := w.state.privacyAllocation, w.state.privacyAdmission, w.state.privacyReceipt
	if a == nil || p == nil || p.active || !p.initialDone || !p.finalDone || r == nil || r.Status != identity.PrivacyExportQueued {
		return zero, false
	}
	s := r.Snapshot
	if p.command.Binding != w.state.binding || p.digest != a.intentDigest || r.IntentDigest != a.intentDigest || s.SchemaMajor != 1 || s.SchemaMinor != 0 ||
		s.ExportID != a.exportID || s.TenantID != w.state.binding.TenantID || s.SubjectID != w.state.binding.UserID || s.CommandID != w.state.binding.CommandID ||
		s.PrivacyEpoch != a.privacyEpoch || s.RequestedAtMicroseconds != a.requestedAtMicroseconds {
		return zero, false
	}
	return s, true
}

func privacyExportAuditMatchesWork(w Work, record audit.Record) bool {
	s, ok := privacyExportAuditSnapshot(w)
	if !ok || record.Subject().ID() != string(s.ExportID) || !record.OccurredAt().Equal(time.UnixMicro(s.RequestedAtMicroseconds)) {
		return false
	}
	attrs := record.Attributes()
	return attrs["privacy.epoch"] == strconv.FormatUint(s.PrivacyEpoch, 10) && attrs["privacy.watermark_version"] == strconv.FormatUint(uint64(s.SchemaMajor), 10)
}

// stagePrivacyExportAudit records only successful provisional allocation. The
// original transaction still owns audit persistence and terminal commitment.
// A failure before allocation has no export aggregate to record here.
func stagePrivacyExportAudit(ctx context.Context, w Work) error {
	if err := w.usable(); err != nil {
		return err
	}
	snapshot, ok := privacyExportAuditSnapshot(w)
	if ctx == nil || !ok {
		return w.fail(w.state.ctx, invalidAudit())
	}
	binding := w.state.binding
	export := string(snapshot.ExportID)
	attrs := map[string]string{
		"identity.profile": "identity.security.v1", "command.id": string(binding.CommandID), "retention.class": "protected",
		"aggregate.type": privacyExportAuditSubject, "aggregate.id": export, "aggregate.before_version": "0", "aggregate.after_version": "1",
		"privacy.epoch": strconv.FormatUint(snapshot.PrivacyEpoch, 10),
		// In V1 this is the version of the watermark format (the snapshot
		// schema), not the lifecycle sequence, epoch or MAC key version.
		"privacy.watermark_version": strconv.FormatUint(uint64(snapshot.SchemaMajor), 10),
	}
	b, err := audit.NewBuilder(audit.BuilderConfig{Limits: securityAuditLimits(), IDGenerator: func() (string, error) {
		id, err := identity.NewSubjectID()
		return string(id), err
	}})
	if err != nil {
		return w.fail(w.state.ctx, invalidAudit())
	}
	record, err := b.Build(audit.RecordInput{
		OccurredAt: time.UnixMicro(snapshot.RequestedAtMicroseconds).UTC(), Action: privacyExportRequestAuditAction,
		Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Changes: audit.ChangeSetInput{Redacted: true},
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)},
		Subject: audit.SubjectInput{Type: privacyExportAuditSubject, ID: export},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}, Attributes: attrs,
	})
	if err != nil {
		return w.fail(w.state.ctx, invalidAudit())
	}
	keys := make([]string, 0, len(attrs))
	for key := range attrs {
		keys = append(keys, key)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true, AllowedAttributes: keys})
	if err != nil {
		return w.fail(w.state.ctx, invalidAudit())
	}
	record, err = redactor.Redact(ctx, record)
	if err != nil {
		return w.fail(ctx, readFailure(ctx, err))
	}
	return w.StageAudit(0, record)
}
