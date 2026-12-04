package postgres

import (
	"context"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

const auditInvestigationVersion uint64 = 1 // The selected investigation is immutable.

// AuditExportEvidence is the bounded, non-payload metadata for the exact
// original protected event linked to a sealed export artifact.
type AuditExportEvidence struct {
	// AuditID is the new native event ID, distinct from the investigation ID.
	AuditID identity.AuditID
	// Reason is the configured registered export reason, at most 512 bytes.
	Reason string
	// QueryProjectionDigest is the lowercase 64-hex query/request commitment.
	QueryProjectionDigest string
	// RecordCount counts only records in the bounded redacted result.
	RecordCount uint32
	// ByteCount is the exact length of that redacted result.
	ByteCount uint64
}

// RecordAuditExportEvidence supplies the coordinator with metadata from the
// exact currently applying export contributor. This does not stage an audit,
// commit an artifact or grant disclosure, and cannot be called after Apply.
func (w Work) RecordAuditExportEvidence(owner FeatureExecutionContributor, evidence AuditExportEvidence) error {
	binding, feature, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if !w.state.featureApplying || !auditExportSelected(&feature) || w.state.auditExportEvidence != nil ||
		!validAuditExportEvidence(binding, audit.OutcomeSucceeded, evidence) {
		return w.fail(w.state.ctx, invalidAudit())
	}
	w.state.auditExportEvidence = &evidence
	return nil
}

func auditExportLimits() audit.Limits {
	limits := securityAuditLimits()
	limits.MaxFieldBytes = 512 // Audit Export's registered reason ceiling.
	return limits
}

func validAuditExportEvidence(binding identity.CommandBinding, outcome audit.Outcome, e AuditExportEvidence) bool {
	if !validAuditExportBinding(binding) || !randomAuditID(string(e.AuditID)) || string(e.AuditID) == binding.RecordID ||
		e.RecordCount > 10000 || e.ByteCount > 64<<20 || !validAuditExportDigest(e.QueryProjectionDigest) {
		return false
	}
	if outcome != audit.OutcomeSucceeded {
		return e.RecordCount == 0 && e.ByteCount == 0 && auditOutcomeReason(outcome, e.Reason)
	}
	if len(e.Reason) == 0 || len(e.Reason) > 512 || e.RecordCount > 0 && e.ByteCount == 0 {
		return false
	}
	for i := range len(e.Reason) {
		c := e.Reason[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validAuditExportDigest(text string) bool {
	if len(text) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(text)
	return err == nil && hex.EncodeToString(decoded) == text && [32]byte(decoded) != ([32]byte{})
}

func buildAuditExportAudit(ctx context.Context, binding identity.CommandBinding, now time.Time, outcome audit.Outcome, evidence AuditExportEvidence) (audit.Record, error) {
	if ctx == nil || !validAuditExportEvidence(binding, outcome, evidence) {
		return audit.Record{}, invalidAudit()
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{Limits: auditExportLimits(), IDGenerator: func() (string, error) { return string(evidence.AuditID), nil }})
	if err != nil {
		return audit.Record{}, invalidAudit()
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: auditExportOperationID, ReasonCode: evidence.Reason, Outcome: outcome,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)},
		Subject: audit.SubjectInput{Type: auditExportSubject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{NoChange: true},
		Attributes: map[string]string{
			// The native append owner requires the profile and opaque custody link.
			"identity.profile": "identity.security.v1", "command.id": string(binding.CommandID), "retention.class": "protected",
			"query_projection_digest": evidence.QueryProjectionDigest,
			"result_count":            strconv.FormatUint(uint64(evidence.RecordCount), 10), "result_bytes": strconv.FormatUint(evidence.ByteCount, 10),
		},
	})
	if err != nil {
		return audit.Record{}, invalidAudit()
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true,
		AllowedAttributes: []string{"identity.profile", "command.id", "retention.class", "query_projection_digest", "result_count", "result_bytes"}})
	if err != nil {
		return audit.Record{}, invalidAudit()
	}
	return redactor.Redact(ctx, record)
}

func validAuditExportRecord(binding identity.CommandBinding, record audit.Record) bool {
	attrs := record.Attributes()
	ctx := record.Context()
	if !record.RedactionApplied() || record.Description() != "" || record.Action() != auditExportOperationID || !record.Changes().NoChange() || record.Integrity().Enabled() ||
		len(attrs) != 6 || attrs["identity.profile"] != "identity.security.v1" || attrs["command.id"] != string(binding.CommandID) || attrs["retention.class"] != "protected" ||
		record.Subject().Type() != auditExportSubject || record.Subject().ID() != binding.RecordID ||
		record.Actor().ID() != string(binding.ActorID) || record.Actor().Kind() != audit.ActorHuman || record.Actor().DelegatedBy() != (audit.Actor{}) ||
		ctx.TenantID() != string(binding.TenantID) || ctx.CorrelationID() != binding.CorrelationID ||
		ctx.CausationID() != "" || ctx.RequestID() != "" || ctx.TraceID() != "" || ctx.IdempotencyID() != "" || ctx.NetworkOrigin() != "" || ctx.UserAgent() != "" ||
		ctx.SourceService() != "" || ctx.SourceVersion() != "" || ctx.Environment() != "" ||
		record.Policy() != (audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}) {
		return false
	}
	count, countErr := strconv.ParseUint(attrs["result_count"], 10, 32)
	size, sizeErr := strconv.ParseUint(attrs["result_bytes"], 10, 64)
	if countErr != nil || sizeErr != nil || count > 10000 || strconv.FormatUint(count, 10) != attrs["result_count"] || strconv.FormatUint(size, 10) != attrs["result_bytes"] {
		return false
	}
	return validAuditExportEvidence(binding, record.Outcome(), AuditExportEvidence{AuditID: identity.AuditID(record.ID()), Reason: record.ReasonCode(),
		QueryProjectionDigest: attrs["query_projection_digest"], RecordCount: uint32(count), ByteCount: size})
}

func auditExportFailureRecord(ctx context.Context, binding identity.CommandBinding, now time.Time, class string) (audit.Record, error) {
	var outcome audit.Outcome
	var reason string
	switch class {
	case "denied", "reauthentication-required":
		outcome, reason = audit.OutcomeDenied, "not_authorized"
	case "conflict":
		outcome, reason = audit.OutcomeDenied, "conflict"
	case "cancelled":
		outcome, reason = audit.OutcomeFailed, "cancelled"
	case "deadline-exceeded":
		outcome, reason = audit.OutcomeFailed, "timeout"
	case "dependency-failure":
		outcome, reason = audit.OutcomeFailed, "provider_unavailable"
	default:
		return audit.Record{}, invalidAudit()
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		return audit.Record{}, invalidAudit()
	}
	scope := auditExportAuditDigest(binding)
	return buildAuditExportAudit(ctx, binding, now, outcome, AuditExportEvidence{AuditID: identity.AuditID(id), Reason: reason, QueryProjectionDigest: hex.EncodeToString(scope[:])})
}
