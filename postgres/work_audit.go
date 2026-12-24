package postgres

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// AuditPlan declares one required security event slot before SQL execution.
// Values are copied by the coordinator, never changed in flight. SchemaVersion
// is the audit canonical schema (currently 1), not the command schema. Each
// index requires exactly one record; indices increase strictly, at most 64.
// Byte bounds may lower but never exceed the 16 KiB identity security profile.
// RetentionPolicyVersion is the exact durable policy selected at admission;
// staging does not read or mutate retention policy. The closed API-key
// verification profile declares its maximum slots; the coordinator selects
// the update slot only for an actual strict permission reduction, and rollback
// selects authentication alone. Other profiles require every declared slot.
// Zero and Required=false
// are invalid. This declaration alone grants no persistence authority.
type AuditPlan struct {
	EventType              string
	SchemaVersion          uint32
	EventIndex             uint16
	BindingDigest          [32]byte
	RetentionPolicyVersion uint64
	RequiredRecordCount    uint16
	MaxRecordBytes         uint32
	MaxAggregateBytes      uint32
	Required               bool
	// RetentionClass is required by native v2 feature plans: standard or
	// protected, selected by the owning native policy. Kernel plans leave
	// it empty and preserve their established action-to-retention mapping.
	RetentionClass string
}

type workAudits struct {
	plans   []AuditPlan
	records []audit.Record
	staged  []bool
	ids     map[string]struct{}
	bytes   int
}

func securityAuditLimits() audit.Limits {
	return audit.Limits{MaxRecordBytes: 16384, MaxFieldBytes: 256, MaxDescriptionBytes: 1, MaxAttributeEntries: 32, MaxAttributeBytes: 8192, MaxChangeEntries: 32, MaxChangeBytes: 8192, MaxIntegrityBytes: 32}
}

// AuditBindingDigest computes the domain-separated deterministic binding of a
// kernel event to the exact core command, actor and target. It includes neither
// event ID nor outcome: Builder owns random IDs, and success/denial/failure is
// selected at execution. It is correlation, not authentication or redaction
// evidence. Invalid/mismatched scopes return redacted InvalidInputError.
// The current kernel profile accepts redacted/no-change records only; broader
// feature profiles and typed event construction remain under development.
// For a privacy export request the digest names the original user reservation.
// StageAudit separately checks the allocated export against that same Work;
// digest validation alone cannot prove which export the transaction allocated.
func AuditBindingDigest(binding identity.CommandBinding, record audit.Record) ([32]byte, error) {
	if binding.OperationID == privacyExportRequestOperation || record.Action() == privacyExportRequestAuditAction {
		return privacyExportAuditBindingDigest(binding, record)
	}
	if binding.OperationID == identity.GlobalAuthorityAdvanceOperation {
		if record.Action() != identity.GlobalAuthorityAdvanceOperation || record.Attributes()["retention.class"] != "protected" {
			return [32]byte{}, invalidAudit()
		}
		return securityAuditBindingDigest(binding, nil, deploymentAuthoritySubject, binding.RecordID, record)
	}
	target, kind := string(binding.UserID), "user"
	if binding.RecordID != "" && binding.OperationID != identity.DirectoryUserImportOperation {
		target = binding.RecordID
		if strings.HasPrefix(binding.OperationID, "identity.account.") {
			kind = "account"
		} else if strings.HasPrefix(binding.OperationID, "identity.identifier.") {
			kind = "identifier"
		} else {
			return [32]byte{}, invalidAudit()
		}
	}
	return securityAuditBindingDigest(binding, nil, kind, target, record)
}

// FeatureAuditBindingDigest binds a native feature audit's exact registered
// owner/schema/record policy, actor and primary target kind. It grants neither
// authentication nor registration. The native adapter must validate subjectType
// and every required action before admission. API-key principals use audit's
// service actor representation; their distinct kind remains in command scope.
// Invalid/mismatched bindings return redacted InvalidInputError; no IO occurs.
func FeatureAuditBindingDigest(binding identity.CommandBinding, operation identity.FeatureOperation, subjectType string, record audit.Record) ([32]byte, error) {
	if auditExportClaimed(operation.OperationID, operation.SchemaID) {
		if operation != AuditExportRegistration().Operation || subjectType != auditExportSubject || !validAuditExportRecord(binding, record) {
			return [32]byte{}, invalidAudit()
		}
		return auditExportAuditDigest(binding), nil
	}
	if binding.ValidateFor(operation) != nil || !auditName(subjectType) {
		return [32]byte{}, invalidAudit()
	}
	kind, target, err := featureAuditRecordScope(binding, operation, subjectType, record.Action())
	if err != nil {
		return [32]byte{}, err
	}
	return securityAuditBindingDigest(binding, &operation, kind, target, record)
}

const (
	scimBulkAdmitAudit      = "identity.scim.bulk_admit"
	scimBulkApplyChildAudit = "identity.scim.bulk_apply_child"
)

func featureAuditRecordScope(binding identity.CommandBinding, operation identity.FeatureOperation, subjectType, action string) (string, string, error) {
	if action == scimBulkAdmitAudit {
		parent := string(binding.CommandID)
		if operation != scimBulkFeatureOperation() || subjectType != "scim_bulk" || binding.ActorKind != authorization.SubjectServiceAccount || binding.RecordID != parent || binding.CorrelationID != parent {
			return "", "", invalidAudit()
		}
		return subjectType, parent, nil
	}
	if action != scimBulkApplyChildAudit {
		return subjectType, featureAuditTargetID(binding, operation), nil
	}
	// A child audit identifies the retained command, not its projected resource;
	// the parent remains in correlation and the lifecycle names that projection.
	parent, err := identity.ParseCommandID(binding.CorrelationID)
	group := featureFailureSubject(operation) == "scim_group" && subjectType == "scim_group"
	user := featureFailureSubject(operation) == "scim_user" && subjectType == "scim_user"
	invalidChild := operation == SCIMBulkInvalidChildOperation() && subjectType == "scim_bulk_child" && scimBulkInvalidChildBinding(binding)
	if err != nil || parent == binding.CommandID || !group && !user && !invalidChild || binding.ActorKind != authorization.SubjectServiceAccount {
		return "", "", invalidAudit()
	}
	return "scim_bulk_child", string(binding.CommandID), nil
}

func featureAuditTargetID(binding identity.CommandBinding, operation identity.FeatureOperation) string {
	if (operation == apiKeyVerificationOperation(false) || operation == organizationAPIKeyVerificationOperation()) && binding.ActorKind == authorization.SubjectAPIKey {
		// Read-only verification has no mutation RecordID. The credential actor,
		// not its human owner, is the actual authentication/mutation target.
		return string(binding.ActorID)
	}
	return featureTargetID(binding)
}

// featureTargetID preserves the descriptor-selected subject namespace when a
// feature has no separate record. Anonymous flow IDs are never user IDs.
func featureTargetID(binding identity.CommandBinding) string {
	if binding.RecordID != "" {
		return binding.RecordID
	}
	if binding.UserID != "" {
		return string(binding.UserID)
	}
	return binding.AnonymousFlowID
}

func securityAuditBindingDigest(binding identity.CommandBinding, feature *identity.FeatureOperation, kind, target string, record audit.Record) ([32]byte, error) {
	probe := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Microsecond}
	if feature != nil {
		probe.Feature = &identity.FeatureReceipt{Operation: *feature}
	}
	attrs := record.Attributes()
	if feature != nil && *feature == otpEmailVerificationOperation() && attrs["authentication.recovery_path"] != "email_verification_otp" {
		return [32]byte{}, invalidAudit()
	}
	if feature != nil && *feature == otpEmailChangeOperation() && attrs["authentication.recovery_path"] != "email_change_otp" {
		return [32]byte{}, invalidAudit()
	}
	actor := record.Actor()
	if probe.Validate() != nil || record.Context().TenantID() != string(binding.TenantID) || record.Context().CorrelationID() != binding.CorrelationID || attrs["command.id"] != string(binding.CommandID) || record.Policy().PolicyID != binding.PolicyID || record.Policy().Version != strconv.FormatUint(binding.PolicyVersion, 10) || actor.ID() != string(binding.ActorID) || actor.DelegatedBy() != (audit.Actor{}) {
		return [32]byte{}, invalidAudit()
	}
	service := binding.ActorKind == authorization.SubjectServiceAccount || feature != nil && binding.ActorKind == authorization.SubjectAPIKey
	if binding.ActorKind == authorization.SubjectUser && actor.Kind() != audit.ActorHuman || service && actor.Kind() != audit.ActorService || binding.ActorKind != authorization.SubjectUser && !service {
		return [32]byte{}, invalidAudit()
	}
	if !validSecurityAuditSubjectID(record, record.Subject().ID()) || !auditName(record.Subject().Type()) {
		return [32]byte{}, invalidAudit()
	}
	if attrs["aggregate.id"] != target || attrs["aggregate.type"] != kind || attrs["aggregate.before_version"] == "" || attrs["aggregate.after_version"] == "" || record.Subject().Type() != kind || record.Subject().ID() != target {
		return [32]byte{}, invalidAudit()
	}
	if (strings.HasPrefix(binding.OperationID, "identity.admin.") || binding.OperationID == "identity.user.update-admin" || binding.LinkMode == identity.AccountLinkAdministrative) && attrs["retention.class"] != "protected" {
		return [32]byte{}, invalidAudit()
	}
	domain := "identity-audit-binding-v1"
	if feature != nil {
		domain = "identity-feature-audit-binding-v1"
	}
	return securityAuditScopeDigest(binding, feature, kind, target, actor.Kind(), domain), nil
}

func securityAuditScopeDigest(binding identity.CommandBinding, feature *identity.FeatureOperation, kind, target string, actorKind audit.ActorKind, domain string) [32]byte {
	encoded := cborMap(map[string][]byte{"domain": cborText(domain), "command": commandSafeFields(binding, feature), "actor_kind": cborUint(uint64(actorKind)), "actor_id": cborText(string(binding.ActorID)), "subject_type": cborText(kind), "subject_id": cborText(target)})
	return sha256.Sum256(encoded)
}

// bindAuditPlans is coordinator-private and must precede any SQL or staging.
// No adapter can late-enlist an audit slot or restart a staging budget.
func bindAuditPlans(w Work, plans []AuditPlan) error {
	if err := w.usable(); err != nil {
		return err
	}
	// Ordinary kernel commands declare one action. The closed OAuth link
	// profile additionally requires its two orchestration actions; unlink
	// requires its distinct orchestration action. Feature
	// composition declares its own exhaustive mapping. Slots freeze before IO.
	if w.state.audits != nil || w.state.sqlStarted {
		return invalidAudit()
	}
	if err := validateWorkAuditPlans(w, plans); err != nil {
		return err
	}
	w.state.audits = &workAudits{plans: append([]AuditPlan(nil), plans...), records: make([]audit.Record, len(plans)), staged: make([]bool, len(plans)), ids: make(map[string]struct{})}
	return nil
}

func validateWorkAuditPlans(w Work, plans []AuditPlan) error {
	if w.state.feature == nil {
		if len(plans) == 2 && w.state.execution != nil {
			plan := w.state.execution.reservation.plan
			if plan != nil && plan.accountUnlink != nil {
				return validateOAuthAccountUnlinkAudits(w.state.binding, plans)
			}
		}
		if len(plans) == 3 && w.state.execution != nil {
			plan := w.state.execution.reservation.plan
			if plan != nil && plan.accountLinkState != nil {
				return validateOAuthAccountLinkAudits(w.state.binding, plans)
			}
		}
		return validateKernelAuditPlans(w.state.binding, plans)
	}
	if !auditName(w.state.subjectType) || len(plans) == 0 || len(plans) > 64 {
		return invalidAudit()
	}
	for i, p := range plans {
		if !featureEventName(p.EventType) || p.RetentionClass != "standard" && p.RetentionClass != "protected" || p.SchemaVersion != 1 || p.BindingDigest == ([32]byte{}) || p.RetentionPolicyVersion == 0 || p.RequiredRecordCount != 1 || !p.Required || p.MaxRecordBytes == 0 || p.MaxRecordBytes > 16384 || p.MaxAggregateBytes < p.MaxRecordBytes || p.MaxAggregateBytes > 16384 || i > 0 && plans[i-1].EventIndex >= p.EventIndex {
			return invalidAudit()
		}
	}
	return nil
}

func validateKernelAuditPlans(binding identity.CommandBinding, plans []AuditPlan) error {
	if len(plans) != 1 {
		return invalidAudit()
	}
	for i, p := range plans {
		actionAllowed := kernelAuditAction(p.EventType) || binding.OperationID == privacyExportRequestOperation && p.EventType == privacyExportRequestAuditAction
		if p.RetentionClass != "" || !actionAllowed || p.EventType != kernelCommandAudit(binding.OperationID) || p.SchemaVersion != 1 || p.BindingDigest == ([32]byte{}) || p.RetentionPolicyVersion == 0 || p.RequiredRecordCount != 1 || !p.Required || p.MaxRecordBytes == 0 || p.MaxRecordBytes > 16384 || p.MaxAggregateBytes < p.MaxRecordBytes || p.MaxAggregateBytes > 16384 || i > 0 && plans[i-1].EventIndex >= p.EventIndex {
			return invalidAudit()
		}
		if binding.OperationID == privacyExportRequestOperation {
			digest, err := privacyExportAuditScope(binding)
			if err != nil || p.EventIndex != 0 || p.BindingDigest != digest {
				return invalidAudit()
			}
		}
	}
	return nil
}

// StageAudit stages a canonical privacy-processed audit record at its exact
// declared index. It preserves Builder's opaque random ID, rejects duplicate
// IDs/indices, mismatched binding/schema/action and oversized or non-profile
// records, and poisons Work on admission failure. Work lifetime applies even
// though this method performs no I/O. It never calls user policy, a sink, or a
// transaction closer. The future registered audit contributor must persist these
// records through this same Work before terminalization; staging alone is not
// durable audit delivery or evidence that a command committed.
func (w Work) StageAudit(index uint16, record audit.Record) error {
	if err := w.usable(); err != nil {
		return err
	}
	deny := func() error { return w.fail(w.state.ctx, invalidAudit()) }
	a := w.state.audits
	if a == nil {
		return deny()
	}
	position := -1
	for i, p := range a.plans {
		if p.EventIndex == index {
			position = i
			break
		}
	}
	if position < 0 || a.staged[position] {
		return deny()
	}
	p := a.plans[position]
	if w.state.feature != nil && record.Attributes()["retention.class"] != p.RetentionClass {
		return deny()
	}
	if _, exists := a.ids[record.ID()]; exists {
		return deny()
	}
	boundSubject := w.state.subjectType
	if w.state.feature != nil {
		var err error
		boundSubject, _, err = featureAuditRecordScope(w.state.binding, w.state.feature.Operation, boundSubject, p.EventType)
		if err != nil {
			return deny()
		}
	} else if w.state.binding.OperationID == privacyExportRequestOperation {
		if !privacyExportAuditMatchesWork(w, record) {
			return deny()
		}
		boundSubject = privacyExportAuditSubject
	}
	validRecord := false
	limits := securityAuditLimits()
	if auditExportSelected(w.state.feature) {
		validRecord = boundSubject == auditExportSubject && validAuditExportRecord(w.state.binding, record)
		limits = auditExportLimits()
	} else {
		validRecord = validFeatureSecurityAuditRecord(record, boundSubject, func(key string) bool { return declaredFeatureAuditKey(w, key) }) && validFeatureAuditAttributeValues(w, record.Attributes())
	}
	if record.Action() != p.EventType || !validRecord {
		return deny()
	}
	if reason, present := record.Attributes()["admin.reason"]; present && !validAdminPasswordSetStagedReason(w, reason) {
		return deny()
	}
	digest, err := AuditBindingDigest(w.state.binding, record)
	if w.state.feature != nil {
		digest, err = FeatureAuditBindingDigest(w.state.binding, w.state.feature.Operation, w.state.subjectType, record)
	}
	if err != nil || digest != p.BindingDigest {
		return deny()
	}
	encoded, err := audit.CanonicalJSON(record)
	if err != nil || len(encoded) > int(p.MaxRecordBytes) || len(encoded) > int(p.MaxAggregateBytes) || len(encoded) > (1<<20)-a.bytes {
		return deny()
	}
	if _, err = audit.ParseCanonicalJSON(encoded, limits); err != nil {
		return deny()
	}
	if err = w.usable(); err != nil {
		return err
	}
	a.records[position] = record
	a.staged[position] = true
	a.ids[record.ID()] = struct{}{}
	a.bytes += len(encoded)
	return nil
}

func completeAudits(w Work) error {
	if err := w.usable(); err != nil {
		return err
	}
	if w.state.audits == nil {
		return invalidAudit()
	}
	for _, staged := range w.state.audits.staged {
		if !staged {
			return invalidAudit()
		}
	}
	return nil
}

func validKernelAuditRecord(r audit.Record) bool {
	return validSecurityAuditRecord(r, "")
}

func validSecurityAuditRecord(r audit.Record, featureSubject string) bool {
	return validFeatureSecurityAuditRecord(r, featureSubject, nil)
}

// validFeatureSecurityAuditRecord is validSecurityAuditRecord that also
// admits the keys declared reports as the Work feature's declared extra
// attributes; the caller separately checks their values.
func validFeatureSecurityAuditRecord(r audit.Record, featureSubject string, declared func(string) bool) bool {
	if !r.RedactionApplied() || r.Description() != "" || !kernelAuditContext(r.Context()) || !randomAuditID(r.ID()) || !auditOutcomeReason(r.Outcome(), r.ReasonCode()) {
		return false
	}
	changes := r.Changes()
	if len(changes.Before()) != 0 || len(changes.After()) != 0 || !changes.NoChange() && !changes.Redacted() {
		return false
	}
	attrs := r.Attributes()
	if attrs["identity.profile"] != "identity.security.v1" || attrs["retention.class"] != "standard" && attrs["retention.class"] != "protected" || len(attrs) > 32 {
		return false
	}
	if r.Action() == identity.GlobalAuthorityAdvanceOperation && (attrs["retention.class"] != "protected" || r.Subject().Type() != deploymentAuthoritySubject) {
		return false
	}
	privacyExport := r.Action() == privacyExportRequestAuditAction && r.Subject().Type() == privacyExportAuditSubject && featureSubject == privacyExportAuditSubject
	for key, value := range attrs {
		switch key {
		case "admin.reason":
			if !validAdminPasswordSetAuditAttribute(r, featureSubject, value) {
				return false
			}
		case "authentication.recovery_path":
			matched := value == "email_verification_otp" && r.Action() == "identity.otp.email-verify" || value == "email_change_otp" && r.Action() == "identity.otp.email-change-confirm"
			if !matched || attrs["retention.class"] != "protected" || r.Subject().Type() != "identifier" {
				return false
			}
		case "identity.profile", "command.id", "retention.class":
		case "aggregate.id":
			if !validSecurityAuditSubjectID(r, value) {
				return false
			}
		case "aggregate.type":
			deployment := value == deploymentAuthoritySubject && r.Action() == identity.GlobalAuthorityAdvanceOperation
			if value != "user" && value != "account" && value != "identifier" && !deployment && (featureSubject == "" || value != featureSubject) {
				return false
			}
		case "aggregate.before_version", "aggregate.after_version":
			v, e := strconv.ParseUint(value, 10, 64)
			if e != nil || strconv.FormatUint(v, 10) != value {
				return false
			}
		case "privacy.epoch", "privacy.watermark_version":
			if !privacyExport || !positivePrivacyAuditVersion(value) {
				return false
			}
		case "authorization.reason", "error.code":
			if !auditReason(value) {
				return false
			}
		default:
			if declared == nil || !declared(key) {
				return false
			}
		}
	}
	return true
}

func validSecurityAuditSubjectID(r audit.Record, id string) bool {
	if r.Action() == identity.GlobalAuthorityAdvanceOperation && r.Subject().Type() == deploymentAuthoritySubject {
		// Match the existing deployment schema's exact opaque IDs. This is
		// never used for filenames, SQL identifiers or generic audit subjects.
		return queryScopeText(id)
	}
	return auditSafeID(id)
}

func kernelAuditContext(c audit.RecordContext) bool {
	if c.NetworkOrigin() != "" || c.UserAgent() != "" {
		return false
	}
	for _, s := range []string{c.TenantID(), c.CorrelationID(), c.CausationID(), c.RequestID(), c.TraceID(), c.IdempotencyID()} {
		if s != "" && !auditSafeID(s) {
			return false
		}
	}
	for _, s := range []string{c.SourceService(), c.SourceVersion(), c.Environment()} {
		if len(s) > 64 {
			return false
		}
		for _, b := range []byte(s) {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == '_') {
				return false
			}
		}
	}
	return true
}
func auditOutcomeReason(outcome audit.Outcome, reason string) bool {
	switch outcome {
	case audit.OutcomeSucceeded:
		return reason == "completed"
	case audit.OutcomeUnknown:
		return reason == "commit_unknown"
	case audit.OutcomeFailed:
		return reason == "provider_unavailable" || reason == "timeout" || reason == "cancelled"
	case audit.OutcomeDenied:
		return auditReason(reason) && reason != "completed" && reason != "commit_unknown" && reason != "provider_unavailable" && reason != "timeout" && reason != "cancelled"
	}
	return false
}

func kernelAuditAction(s string) bool {
	switch s {
	case identity.DeletionRequestOperation, identity.DeletionConfirmOperation:
		return true
	case identity.DirectoryUserImportOperation, identity.GlobalAuthorityAdvanceOperation:
		return true
	case "identity.user.create", "identity.user.update", "identity.user.suspend", "identity.user.restore", "identity.user.anonymize", "identity.user.delete", "identity.account.link", "identity.account.unlink", "identity.identifier.add", "identity.identifier.request_verification", "identity.identifier.verify", "identity.identifier.change", "identity.identifier.remove":
		return true
	}
	return false
}
func kernelCommandAudit(s string) string {
	switch s {
	case privacyExportRequestOperation:
		return privacyExportRequestAuditAction
	case "identity.account.link-token":
		return "identity.account.link"
	case "identity.identifier.attach":
		return "identity.identifier.add"
	case "identity.identifier.replace", "identity.identifier.make-primary":
		// Primary selection changes the existing identifier; it is not a new
		// identifier or a verification event and has no synonymous audit action.
		return "identity.identifier.change"
	case "identity.user.update-admin", "identity.profile.update":
		return "identity.user.update"
	case "identity.admin.user-ban":
		return "identity.user.suspend"
	case "identity.admin.user-unban":
		return "identity.user.restore"
	case "identity.admin.user-delete":
		return "identity.user.delete"
	}
	if kernelAuditAction(s) {
		return s
	}
	return ""
}
func randomAuditID(s string) bool {
	if _, err := identity.ParseSubjectID(s); err == nil {
		return true
	}
	if len(s) != 32 {
		return false
	}
	id, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(id) != s {
		return false
	}
	for _, b := range id {
		if b != 0 {
			return true
		}
	}
	return false
}
func auditReason(s string) bool {
	switch s {
	case "completed", "invalid_input", "not_authenticated", "not_authorized", "not_found_hidden", "conflict", "expired", "replayed", "rate_limited", "risk_denied", "step_up_required", "provider_denied", "provider_unavailable", "timeout", "cancelled", "commit_unknown":
		return true
	}
	return false
}
func auditSafeID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func auditName(s string) bool {
	if len(s) == 0 || len(s) > 96 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
func invalidAudit() error { return identity.InvalidInputError{Field: "audit_staging"} }
