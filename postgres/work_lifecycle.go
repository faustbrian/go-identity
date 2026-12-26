package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// LifecycleContributor is the open outbox-owned same-Work lifecycle phase.
// Only the Coordinator invokes it after complete staging. Implementations
// persist these safe events atomically with the mutation, preserve deterministic
// IDs and reject different bytes under an existing ID. They must not retain
// Work, close or begin transactions, invoke caller hooks or perform network I/O.
// Success means staging, not commit or downstream consumer acknowledgement.
type LifecycleContributor interface {
	Contributor
	PersistLifecycle(context.Context, Work) error
}

// LifecyclePlan declares one kernel or registered feature lifecycle event
// before SQL. Kernel EventType is the exact supported command mapping. Kernel
// and record-targeted sequential feature versions use the checked successor.
// Kernel user creation and identifier attachment start at 0; account linking
// starts at 0 only for a never-used ID and otherwise preserves its tombstone
// predecessor. Other kernel operations start above 0. Record-free features use
// zero versions; explicit snapshot-import features preserve a positive source
// version from an absent-local predecessor of 0. Native owners fence that
// absence and source authority; lifecycle declaration grants neither.
// The full cascade consumer/checkpoint profile is separate and still pending.
type LifecyclePlan struct {
	EventType     string
	EventIndex    uint16
	BeforeVersion uint64
	AfterVersion  uint64
	// CanonicalEventID selects an explicitly supported native canonical arm.
	// Original command preparation owns this random ID; retries cannot renew it.
	CanonicalEventID identity.LifecycleEventID
}

// StagedLifecycle is an owned, scalar-only safe outbox record. It intentionally
// cannot carry attributes, identifier values, tokens or arbitrary payloads.
// ID is deterministic from command ID, lifecycle class and index; event bytes
// also bind tenant, subject, operation, version transition and occurrence time.
// This projection does not imply a completed cascade or external effect.
type StagedLifecycle struct {
	ID            string
	CommandID     identity.CommandID
	TenantID      identity.TenantID
	UserID        identity.UserID
	OperationID   string
	EventType     string
	EventIndex    uint16
	SubjectType   string
	SubjectID     string
	BeforeVersion uint64
	AfterVersion  uint64
	OccurredAt    time.Time
	// Cascade references the exact pending owner admission, not any
	// consumer acknowledgement. Both fields are omitted for non-cascade events.
	CascadeID         identity.CascadeID `json:",omitempty"`
	CascadeGeneration uint64             `json:",omitempty"`
	// CanonicalEnvelope is an optional closed payload, never another outbox
	// authority. ID above remains the existing retained transport-effect ID.
	CanonicalEnvelope identity.LifecycleEnvelopeV1 `json:"-"`
}

type workLifecycle struct {
	plan    LifecyclePlan
	record  *StagedLifecycle
	cascade *lifecycleCascadeBinding
}

type lifecycleCascadeBinding struct {
	id         identity.CascadeID
	generation uint64
	plan       LifecyclePlan
}

func validateLifecyclePlan(binding identity.CommandBinding, plan *LifecyclePlan) error {
	if plan == nil {
		if binding.OperationID == identity.GlobalAuthorityAdvanceOperation || binding.OperationID == identity.UserAnonymizeOperation || binding.OperationID == identity.DeletionConfirmOperation {
			return invalidLifecycle()
		}
		return nil
	}
	if plan.CanonicalEventID != "" && (binding.OperationID != "identity.user.create" || plan.EventIndex != 0 || plan.BeforeVersion != 0 || plan.AfterVersion != 1 || !validCanonicalLifecycleID(plan.CanonicalEventID, binding.CommandID)) {
		return invalidLifecycle()
	}
	probe := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Microsecond}
	creating := binding.OperationID == "identity.user.create" || binding.OperationID == "identity.identifier.attach" || binding.OperationID == identity.DirectoryUserImportOperation
	wrongInitialVersion := creating && plan.BeforeVersion != 0 || !creating && binding.OperationID != "identity.account.link-token" && plan.BeforeVersion == 0
	validEvent := plan.EventType != "" && plan.EventType == kernelLifecycleEvent(binding.OperationID)
	if binding.OperationID == identity.GlobalAuthorityAdvanceOperation {
		validEvent = plan.EventType == globalAuthorityLogoutEvent || plan.EventType == globalAuthorityCompromiseEvent
	}
	if probe.Validate() != nil || !validEvent || plan.BeforeVersion == ^uint64(0) || plan.AfterVersion != plan.BeforeVersion+1 || wrongInitialVersion {
		return invalidLifecycle()
	}
	return nil
}

const (
	globalAuthorityLogoutEvent     = "authority.global_logged_out.v1"
	globalAuthorityCompromiseEvent = "authority.global_compromised.v1"
)

func bindLifecyclePlan(w Work, plan *LifecyclePlan) error {
	if err := w.usable(); err != nil {
		return err
	}
	valid := plan != nil
	if valid && w.state.feature == nil {
		valid = validateLifecyclePlan(w.state.binding, plan) == nil
	} else if valid {
		valid = featureEventName(plan.EventType) && auditName(w.state.subjectType) &&
			w.state.feature.Operation.ValidateRecordVersions(plan.BeforeVersion, plan.AfterVersion) == nil
	}
	if w.state.lifecycle != nil || w.state.sqlStarted || !valid {
		return invalidLifecycle()
	}
	w.state.lifecycle = &workLifecycle{plan: *plan}
	return nil
}

// StageLifecycle materializes the predeclared event without accepting an
// arbitrary payload. OccurredAt must be the primary UTC instant obtained by
// the trusted adapter through Work.DatabaseTime, microsecond-exact and within
// PostgreSQL years 1..9999. It is not a caller clock/freshness proof. Work does
// not perform I/O or independently check its provenance during staging.
// Undeclared, duplicate or invalid staging poisons Work. Closed, expired or
// failed Work cannot stage. This does not persist or acknowledge delivery.
func (w Work) StageLifecycle(index uint16, occurredAt time.Time) error {
	if err := w.usable(); err != nil {
		return err
	}
	l := w.state.lifecycle
	if l == nil || l.record != nil || index != l.plan.EventIndex || !postgresExactTime(occurredAt) || occurredAt.Location() != time.UTC {
		return w.fail(w.state.ctx, invalidLifecycle())
	}
	if w.state.feature != nil && *w.state.feature == CanonicalSessionRevokeOneRegistration() && l.plan.CanonicalEventID == "" {
		return w.fail(w.state.ctx, invalidLifecycle())
	}
	if w.state.feature != nil && *w.state.feature == CanonicalSessionRevokeFamilyRegistration() && l.plan.CanonicalEventID == "" {
		return w.fail(w.state.ctx, invalidLifecycle())
	}
	b := w.state.binding
	plan := l.plan
	eventUser := b.UserID
	kind, target := "user", string(b.UserID)
	if w.state.feature != nil {
		kind = w.state.subjectType
		target = featureAuditTargetID(b, w.state.feature.Operation)
		if *w.state.feature == PhoneSignupVerifyRegistration() {
			created, identifier, err := phoneSignupCreationLifecycleSubject(w)
			if err != nil {
				return w.fail(w.state.ctx, err)
			}
			eventUser, kind, target = created, "identifier", identifier
		}
		if w.state.apiKeyVerification != nil {
			var err error
			plan, err = apiKeyVerificationLifecyclePlan(w)
			if err != nil {
				return w.fail(w.state.ctx, err)
			}
		}
	} else if b.OperationID == identity.GlobalAuthorityAdvanceOperation {
		kind, target = deploymentAuthoritySubject, b.RecordID
	} else if b.RecordID != "" && b.OperationID != identity.DirectoryUserImportOperation {
		target = b.RecordID
		switch kernelCommandAudit(b.OperationID) {
		case "identity.account.link", "identity.account.unlink":
			kind = "account"
		case "identity.identifier.add", "identity.identifier.change", "identity.identifier.remove":
			kind = "identifier"
		case "identity.identifier.verify":
			kind = "identifier"
		default:
			return w.fail(w.state.ctx, invalidLifecycle())
		}
	}
	cascadeID, cascadeGeneration, err := lifecycleCascadeForEvent(w)
	if err != nil {
		return w.fail(w.state.ctx, err)
	}
	l.record = &StagedLifecycle{ID: lifecycleEventID(b.CommandID, index), CommandID: b.CommandID, TenantID: b.TenantID, UserID: eventUser, OperationID: b.OperationID, EventType: plan.EventType, EventIndex: index, SubjectType: kind, SubjectID: target, BeforeVersion: plan.BeforeVersion, AfterVersion: plan.AfterVersion, OccurredAt: occurredAt}
	if plan.CanonicalEventID != "" {
		var canonical identity.LifecycleEnvelopeV1
		if w.state.feature != nil && *w.state.feature == RiskPolicyChangeRegistration() {
			canonical, err = canonicalRiskPolicyLifecycle(w, plan, occurredAt)
		} else if w.state.feature != nil && *w.state.feature == CanonicalSessionRevokeOneRegistration() {
			canonical, err = canonicalSessionRevokedLifecycle(w, plan, occurredAt)
		} else if w.state.feature != nil && *w.state.feature == CanonicalSessionRevokeFamilyRegistration() {
			canonical, err = canonicalSessionFamilyRevokedLifecycle(w, plan, occurredAt)
		} else if w.state.feature != nil && *w.state.feature == HIBPConfigurationChangeRegistration() {
			canonical, err = canonicalHIBPConfigurationLifecycle(w, plan, occurredAt)
		} else if w.state.feature != nil && *w.state.feature == HIBPCacheResetRegistration() {
			canonical, err = canonicalHIBPCacheResetLifecycle(w, plan, occurredAt)
		} else if w.state.feature != nil && *w.state.feature == CaptchaSiteSecretRotateRegistration() {
			canonical, err = canonicalSecretLifecycle(w, plan, occurredAt)
		} else if w.state.feature != nil && *w.state.feature == CaptchaSiteConfigurationChangeRegistration() {
			canonical, err = canonicalConfigurationLifecycle(w, plan, occurredAt)
		} else if w.state.feature != nil && *w.state.feature == CaptchaSiteDisableRegistration() {
			canonical, err = canonicalSiteLifecycle(w, plan, occurredAt)
		} else {
			canonical, err = canonicalCreationLifecycle(w, plan, occurredAt)
		}
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		l.record.CanonicalEnvelope = canonical
	}
	if cascadeID != "" {
		l.record.CascadeID, l.record.CascadeGeneration = cascadeID, cascadeGeneration
	}
	return nil
}

// Only operation-specific Apply guards may bind a cascade. The native owner
// still persists its generation in the same Work as the protected mutation.
func (w Work) bindLifecycleCascade(ctx context.Context, id identity.CascadeID, generation uint64) (string, error) {
	lifecycle := w.state.lifecycle
	if lifecycle.cascade != nil || lifecycle.record != nil {
		return "", w.fail(ctx, invalidLifecycle())
	}
	lifecycle.cascade = &lifecycleCascadeBinding{id: id, generation: generation, plan: lifecycle.plan}
	return lifecycleEventID(w.state.binding.CommandID, lifecycle.plan.EventIndex), nil
}

func lifecycleCascadeForEvent(w Work) (identity.CascadeID, uint64, error) {
	lifecycle := w.state.lifecycle
	if w.state.binding.OperationID == identity.DeletionConfirmOperation {
		p, bound := w.state.deletion, lifecycle.cascade
		if p == nil || p.receipt == nil || bound == nil || bound.plan != lifecycle.plan || p.receipt.CascadeID != bound.id || p.receipt.Generation != bound.generation ||
			p.receipt.PreviousUserVersion != lifecycle.plan.BeforeVersion || p.receipt.UserVersion != lifecycle.plan.AfterVersion || lifecycle.plan.EventType != deletionRequestedEvent {
			return "", 0, invalidLifecycle()
		}
		return bound.id, bound.generation, nil
	}
	if w.state.binding.OperationID == identity.UserAnonymizeOperation {
		p, bound := w.state.userAnonymize, lifecycle.cascade
		if p == nil || bound == nil || bound.plan != lifecycle.plan || p.CascadeID != bound.id || p.Generation != 1 ||
			bound.generation != 1 || p.Status != identity.RevocationPending || lifecycle.plan.EventType != userAnonymizeRequestedEvent ||
			p.PreviousUserVersion != lifecycle.plan.BeforeVersion || p.UserVersion != lifecycle.plan.AfterVersion {
			return "", 0, invalidLifecycle()
		}
		return bound.id, bound.generation, nil
	}
	if w.state.binding.OperationID == identity.GlobalAuthorityAdvanceOperation {
		p, bound := w.state.globalAuthorityAdvance, lifecycle.cascade
		if p == nil || bound == nil || bound.plan != lifecycle.plan || p.CascadeID != bound.id || p.Generation != 1 || bound.generation != 1 ||
			p.BeforeVersion != lifecycle.plan.BeforeVersion || p.AfterVersion != lifecycle.plan.AfterVersion {
			return "", 0, invalidLifecycle()
		}
		return bound.id, bound.generation, nil
	}
	var purpose string
	if w.state.feature != nil {
		purpose = w.state.feature.Operation.OperationID
	}
	switch purpose {
	case identity.AdminUserDeleteOperation:
		if !validAdminUserDeleteLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	case providerDeletionPurpose:
		if !validProviderDeletionLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	case providerDeletionSettlementPurpose:
		if !validProviderDeletionSettlementLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	case scimConnectionDeletionPurpose:
		if !validSCIMConnectionDeletionLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	case scimConnectionDeletionSettlementPurpose:
		if !validSCIMConnectionDeletionSettlementLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	case scimOrganizationDeletionStepOperation("admit").OperationID:
		if !validSCIMConnectionDeletionLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	case scimOrganizationDeletionStepOperation("settle").OperationID:
		if !validSCIMConnectionDeletionSettlementLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	default:
		switch lifecycle.plan.EventType {
		case providerDeletionRequestedEvent, providerDeletedEvent, scimConnectionDeletionRequestedEvent, scimConnectionDeletedEvent:
			return "", 0, invalidLifecycle()
		}
		if lifecycle.cascade != nil {
			return "", 0, invalidLifecycle()
		}
		return "", 0, nil
	}
	bound := lifecycle.cascade
	if bound == nil || bound.plan != lifecycle.plan || bound.generation != 1 {
		return "", 0, invalidLifecycle()
	}
	return bound.id, bound.generation, nil
}

func lifecycleEventID(commandID identity.CommandID, index uint16) string {
	id := sha256.Sum256(cborMap(map[string][]byte{"profile": cborText("identity-effect-id-v1"), "command_id": cborText(string(commandID)), "class": cborText("lifecycle"), "index": cborUint(uint64(index))}))
	return hex.EncodeToString(id[:])
}

// StagedLifecycle returns one owned record only after the declared event was
// staged and its required audit outcome agrees on the exact aggregate and versions.
// A native SCIM Bulk child audit identifies the originating command while the
// corresponding lifecycle identifies the User or Group projection.
// Conflicting audit evidence poisons Work. An authentication denial in the
// closed API-key verification profile may accompany its independent successful
// permission-reduction audit; only that actual update produces its lifecycle.
// The closed provider-error callback records denial while committing only its
// RP-secret erasure lifecycle, never a signin/session success notification.
// Other denied/failed mutations cannot produce success notifications.
// Missing or invalid Work returns no records.
// The outbox contributor
// must persist it through this same Work before successful terminalization.
func (w Work) StagedLifecycle() ([]StagedLifecycle, error) {
	if err := w.usable(); err != nil {
		return nil, err
	}
	if w.state.lifecycle == nil || w.state.lifecycle.record == nil {
		return nil, invalidLifecycle()
	}
	if err := completeAudits(w); err != nil {
		return nil, err
	}
	r := w.state.lifecycle.record
	if w.state.apiKeyVerification != nil {
		plan, err := apiKeyVerificationLifecyclePlan(w)
		if err != nil || validateAPIKeyVerificationAudits(w) != nil || r.EventType != plan.EventType || r.EventIndex != plan.EventIndex || r.SubjectType != w.state.subjectType || r.SubjectID != featureAuditTargetID(w.state.binding, w.state.feature.Operation) || r.BeforeVersion != plan.BeforeVersion || r.AfterVersion != plan.AfterVersion {
			return nil, w.fail(w.state.ctx, invalidLifecycle())
		}
		return []StagedLifecycle{*r}, nil
	}
	outcome := audit.OutcomeSucceeded
	denial := w.state.feature != nil && oauthCallbackDenialSelected(w.state.feature.Operation)
	if denial {
		if w.state.feature.Contributor != oauthCallbackDenialDescriptor() || r.EventType != "oauth.rp_transaction.denied.v1" || r.SubjectType != "oauth_transaction" || r.BeforeVersion != 1 || r.AfterVersion != 2 {
			return nil, w.fail(w.state.ctx, invalidLifecycle())
		}
		outcome = audit.OutcomeDenied
	}
	for _, record := range w.state.audits.records {
		attributes := record.Attributes()
		if record.Outcome() != outcome || denial && (record.ReasonCode() != "provider_denied" || !record.Changes().Redacted()) ||
			!lifecycleAuditSubjectMatches(w, r, record) || attributes["aggregate.before_version"] != strconv.FormatUint(r.BeforeVersion, 10) || attributes["aggregate.after_version"] != strconv.FormatUint(r.AfterVersion, 10) {
			return nil, w.fail(w.state.ctx, invalidLifecycle())
		}
	}
	return []StagedLifecycle{*w.state.lifecycle.record}, nil
}

func lifecycleAuditSubjectMatches(w Work, event *StagedLifecycle, record audit.Record) bool {
	if w.state.feature != nil && *w.state.feature == PhoneSignupVerifyRegistration() {
		return phoneSignupCreationLifecycleAuditMatches(w, event, record)
	}
	subject := record.Subject()
	if record.Action() != scimBulkApplyChildAudit {
		return subject.Type() == event.SubjectType && subject.ID() == event.SubjectID
	}
	feature := w.state.feature
	binding := w.state.binding
	if feature == nil || !scimBulkChildContributorMatches(*feature) ||
		event.CommandID != binding.CommandID || event.SubjectType != w.state.subjectType || event.SubjectID != binding.RecordID {
		return false
	}
	var expectedEvent string
	switch feature.Operation.OperationID {
	case "identity.scim.user-create":
		expectedEvent = "identity.scim.user_created.v1"
	case "identity.scim.user-replace":
		expectedEvent = "identity.scim.user_replaced.v1"
	case "identity.scim.user-patch":
		expectedEvent = "identity.scim.user_patched.v1"
		if event.BeforeVersion == event.AfterVersion {
			expectedEvent = "identity.scim.user_patch_noop.v1"
		}
	case "identity.scim.user-delete":
		expectedEvent = "identity.scim.user_deleted.v1"
	case "identity.scim.group-create":
		expectedEvent = "identity.scim.group_created.v1"
	case "identity.scim.group-replace":
		expectedEvent = "identity.scim.group_replaced.v1"
	case "identity.scim.group-patch":
		expectedEvent = "identity.scim.group_patched.v1"
		if event.BeforeVersion == event.AfterVersion {
			expectedEvent = "identity.scim.group_patch_noop.v1"
		}
	case "identity.scim.group-delete":
		expectedEvent = "identity.scim.group_deleted.v1"
	default:
		return false
	}
	if event.EventType != expectedEvent {
		return false
	}
	kind, target, err := featureAuditRecordScope(binding, feature.Operation, event.SubjectType, record.Action())
	return err == nil && subject.Type() == kind && subject.ID() == target && record.Context().CorrelationID() == binding.CorrelationID
}

func kernelLifecycleEvent(operation string) string {
	if operation == identity.DeletionConfirmOperation {
		return deletionRequestedEvent
	}
	switch kernelCommandAudit(operation) {
	case identity.DirectoryUserImportOperation:
		return "identity.directory-user-imported.v1"
	case "identity.user.create":
		return "identity.created.v1"
	case "identity.user.update":
		return "identity.updated.v1"
	case "identity.user.suspend":
		return "identity.suspended.v1"
	case "identity.user.restore":
		return "identity.restored.v1"
	case identity.UserAnonymizeOperation:
		return userAnonymizeRequestedEvent
	case "identity.user.delete":
		return "identity.deletion_requested.v1"
	case "identity.account.link":
		return "social_provider.linked.v1"
	case "identity.account.unlink":
		return "social_provider.unlinked.v1"
	case "identity.identifier.add":
		return "identifier.added.v1"
	case "identity.identifier.change":
		return "identifier.changed.v1"
	case "identity.identifier.remove":
		return "identifier.removed.v1"
	case "identity.identifier.verify":
		return "identifier.verified.v1"
	}
	return ""
}

func invalidLifecycle() error { return identity.InvalidInputError{Field: "lifecycle_event"} }
