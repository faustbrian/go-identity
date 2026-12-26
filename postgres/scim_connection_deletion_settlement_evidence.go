package postgres

import (
	"bytes"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SCIMConnectionDeletionSettlementExpectation is the original SCIM owner's
// selected terminal correlation. The owner must obtain it from the exact
// retained connection/cascade admission, not from caller-selected terminal
// pointers. Generation one is the only supported admission profile. CascadeID
// and Generation are shape-checked here; their relationship to the original
// admission must be established by the owner's scoped read.
type SCIMConnectionDeletionSettlementExpectation struct {
	TenantID        identity.TenantID
	ConnectionID    string
	CommandID       identity.CommandID
	CascadeID       identity.CascadeID
	Generation      uint64
	BeforeVersion   uint64
	AfterVersion    uint64
	TerminalEventID string
}

// SCIMConnectionDeletionSettlementEvidence contains the existing retained
// native command claim, journal, outbox binding and primary audit binding.
// The owner must read these exact joined rows for the expected tenant and
// terminal command, including a nonretired claim and matching audit identity.
// Byte slices are borrowed only during validation and must not be mutated
// concurrently. No audit or outbox payload is required after payload pruning.
// These fields are structural evidence, never authority or a durable receipt.
type SCIMConnectionDeletionSettlementEvidence struct {
	Scope                       []byte
	Fingerprint                 []byte
	Plan                        []byte
	Result                      []byte
	FingerprintKeyVersion       int64
	State                       string
	TerminalClass               string
	ResultVersion               int64
	AuditEventID                string
	AuditEventIndex             uint16
	AuditBindingDigest          []byte
	AuditRetentionPolicyVersion uint64
	AuditCanonicalSHA256        []byte
	AuditIdentitySHA256         []byte
	OutboxEventID               string
	OutboxEventIndex            uint16
	OutboxCanonicalSHA256       []byte
}

// ValidateSCIMConnectionDeletionSettlementEvidence checks only the closed,
// currently documented native SCIM terminal history. Exact retained command
// scope, fingerprint-bound plan, committed result, deterministic terminal event
// and primary audit provenance must agree with the original owner's selection.
// A genuine sibling command cannot substitute for the selected connection.
//
// This pure, bounded check performs no I/O, authorization, registration,
// recovery or receipt issuance. It cannot authenticate supplied rows or prove
// their persistence; the native owner remains responsible for obtaining the
// exact joined rows and proving the original cascade/connection relationship.
// Retained hashes are checked for structure and agreement, not reconstructed
// from payloads that may have been pruned. All failures are redacted
// identity.UnavailableError. Inputs must not be mutated concurrently.
func ValidateSCIMConnectionDeletionSettlementEvidence(expected SCIMConnectionDeletionSettlementExpectation, evidence SCIMConnectionDeletionSettlementEvidence) error {
	invalid := identity.UnavailableError{}
	operation := scimConnectionDeletionSettlementOperation()
	if !queryScopeText(string(expected.TenantID)) || expected.Generation != 1 ||
		expected.BeforeVersion == 0 || operation.ValidateRecordVersions(expected.BeforeVersion, expected.AfterVersion) != nil ||
		len(expected.TerminalEventID) != 64 {
		return invalid
	}
	if _, err := identity.ParseSubjectID(expected.ConnectionID); err != nil {
		return invalid
	}
	if _, err := identity.ParseCommandID(string(expected.CommandID)); err != nil {
		return invalid
	}
	if _, err := identity.ParseCascadeID(string(expected.CascadeID)); err != nil {
		return invalid
	}
	if evidence.State != "committed" || evidence.TerminalClass != "committed" || evidence.ResultVersion != 1 ||
		evidence.FingerprintKeyVersion <= 0 || !validSCIMSettlementEvidenceDigest(evidence.Fingerprint) ||
		len(evidence.Plan) == 0 || len(evidence.Plan) > 65536 || len(evidence.Result) == 0 || len(evidence.Result) > maxJournalResultBytes {
		return invalid
	}

	binding, feature, err := decodeObservedScope(evidence.Scope)
	// The terminal settlement is the administrator's, or the organization
	// deletion service actor's settlement of the connection.
	descriptor, actorKind := scimConnectionDeletionSettlementDescriptor(), audit.ActorHuman
	actor := binding.ActorKind == authorization.SubjectUser && binding.ActorID == identity.ActorID(binding.UserID)
	if service := scimOrganizationDeletionStepOperation("settle"); feature != nil && *feature == service {
		operation, descriptor, actorKind = service, SCIMConnectionOrganizationDeletionDescriptor(), audit.ActorService
		actor = binding.ActorKind == authorization.SubjectServiceAccount && binding.UserID == "" && binding.ActorID != ""
	}
	if err != nil || feature == nil || *feature != operation || binding.ValidateFor(operation) != nil ||
		binding.TenantID != expected.TenantID || binding.CommandID != expected.CommandID || binding.RecordID != expected.ConnectionID ||
		!actor || binding.CorrelationID != string(binding.CommandID) {
		return invalid
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(evidence.Fingerprint), evidence.Plan)
	if err != nil || plan.Feature == nil ||
		*plan.Feature != (FeatureRegistration{Operation: operation, Contributor: descriptor}) ||
		plan.SubjectType != "scim_connection" || plan.Lifecycle == nil || len(plan.Audits) != 1 {
		return invalid
	}
	lifecycle := *plan.Lifecycle
	if lifecycle != (LifecyclePlan{EventType: scimConnectionDeletedEvent, BeforeVersion: expected.BeforeVersion, AfterVersion: expected.AfterVersion}) ||
		lifecycleEventID(binding.CommandID, lifecycle.EventIndex) != expected.TerminalEventID ||
		evidence.OutboxEventID != expected.TerminalEventID || evidence.OutboxEventIndex != lifecycle.EventIndex ||
		!validSCIMSettlementEvidenceDigest(evidence.OutboxCanonicalSHA256) {
		return invalid
	}

	primary := plan.Audits[0]
	digest := securityAuditScopeDigest(binding, &operation, "scim_connection", expected.ConnectionID, actorKind, "identity-feature-audit-binding-v1")
	if primary.EventType != operation.OperationID || primary.EventIndex != 0 || primary.SchemaVersion != 1 ||
		primary.RetentionClass != "protected" || primary.RetentionPolicyVersion != 1 || primary.RequiredRecordCount != 1 || !primary.Required ||
		primary.BindingDigest != digest || evidence.AuditEventIndex != primary.EventIndex ||
		evidence.AuditRetentionPolicyVersion != primary.RetentionPolicyVersion || !bytes.Equal(evidence.AuditBindingDigest, digest[:]) ||
		!validSCIMSettlementEvidenceDigest(evidence.AuditCanonicalSHA256) ||
		!validSCIMSettlementEvidenceDigest(evidence.AuditIdentitySHA256) || !bytes.Equal(evidence.AuditCanonicalSHA256, evidence.AuditIdentitySHA256) {
		return invalid
	}
	result, code, err := decodeJournalResultFailure(claimRequest{safeFields: evidence.Scope, feature: feature}, evidence.Result, evidence.TerminalClass)
	if err != nil || code != 0 || result.Binding != binding || result.Outcome != identity.CommitOutcomeCommitted ||
		result.Feature == nil || *result.Feature != (identity.FeatureReceipt{Operation: operation, BeforeVersion: expected.BeforeVersion, AfterVersion: expected.AfterVersion}) ||
		result.AuditEventID != evidence.AuditEventID {
		return invalid
	}
	return nil
}

func validSCIMSettlementEvidenceDigest(value []byte) bool {
	return len(value) == 32 && [32]byte(value) != ([32]byte{})
}
