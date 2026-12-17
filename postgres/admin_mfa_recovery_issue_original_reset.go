package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func adminMFARecoveryIssueOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-recovery-issue",
		SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

// AdminMFARecoveryIssueOriginalResetField anchors historical source correlation
// to this exact proposed issue command. Construction grants no approval,
// permission, freshness, channel authority or recovery capability.
func AdminMFARecoveryIssueOriginalResetField(issue identity.CommandBinding, reset identity.CommandID, successor uint64, cascade identity.CascadeID, generation uint64) (identity.FeatureField, error) {
	if issue.ValidateFor(adminMFARecoveryIssueOperation()) != nil || issue.ActorKind != authorization.SubjectUser || issue.RecordID != string(issue.UserID) || successor < 2 || generation == 0 || reset == issue.CommandID {
		return identity.FeatureField{}, invalidWork()
	}
	if _, err := identity.ParseCommandID(string(reset)); err != nil {
		return identity.FeatureField{}, invalidWork()
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return identity.FeatureField{}, invalidWork()
	}
	wire, err := json.Marshal(struct {
		Domain                   string
		Issue                    identity.CommandBinding
		Reset                    identity.CommandID
		FactorAuthoritySuccessor uint64
		Cascade                  identity.CascadeID
		CascadeGeneration        uint64
	}{"identity-admin-mfa-recovery-issue-original-reset-v1", issue, reset, successor, cascade, generation})
	if err != nil {
		return identity.FeatureField{}, invalidWork()
	}
	digest := sha256.Sum256(wire)
	return identity.FeatureField{Name: "mfa.recovery-issue.original-reset", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

// RequireAdminMFARecoveryIssueOriginalReset validates authoritative retained
// reset history and its actual factor-reset cascade origin in the issue's own
// Apply Work. Pending cascade consumers are not a reason to reject a committed
// reset. The original opaque issue command and current target cannot change.
//
// This does not reconstruct the original reset payload or recompute its HMAC:
// those private native inputs are not supplied. It uses the kernel's immutable
// journal scope/plan/receipt and requires its exact historical key to remain
// retained. Mere native/cascade rows, pending journals and incomplete receipts
// cannot establish reset success. There is no replay, issuance or new approval.
//
// The issue coordinator must separately prove current target/factor/verified
// channel authority, original issue input and newly independently approved intent.
// Reset approval never substitutes for that new authority. Nil here means only
// this historical prerequisite passed, not that any capability was issued.
func (w Work) RequireAdminMFARecoveryIssueOriginalReset(ctx context.Context, owner FeatureExecutionContributor, issue identity.Command, reset identity.CommandID, successor uint64, cascade identity.CascadeID, generation uint64) error {
	if err := w.RequireFeatureCommand(ctx, owner, issue); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	want := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: adminMFARecoveryIssueOperation()}
	if err != nil || registration != want || w.state.execution == nil || !w.state.execution.coordinator.owns(w) {
		return w.fail(ctx, invalidWork())
	}
	return w.requireAdminMFARecoveryIssueResetHistory(ctx, w.state.execution.coordinator, issue, binding, reset, successor, cascade, generation)
}

// RequireAdminMFARecoveryIssuePreparationReset checks the same immutable
// committed reset and cascade during input admission, before preparation can
// generate a capability. This is read-only and available solely to the exact
// registered preparation callback. Apply must repeat the historical fence.
func (w Work) RequireAdminMFARecoveryIssuePreparationReset(ctx context.Context, owner FeatureExecutionContributor, issue identity.Command, reset identity.CommandID, successor uint64, cascade identity.CascadeID, generation uint64) error {
	coordinator, binding, err := w.adminMFARecoveryIssuePreparationScope(ctx, owner, issue)
	if err != nil {
		return err
	}
	return w.requireAdminMFARecoveryIssueResetHistory(ctx, coordinator, issue, binding, reset, successor, cascade, generation)
}

func (w Work) adminMFARecoveryIssuePreparationScope(ctx context.Context, owner FeatureExecutionContributor, issue identity.Command) (*Coordinator, identity.CommandBinding, error) {
	if err := w.usable(); err != nil {
		return nil, identity.CommandBinding{}, err
	}
	s := w.state
	if ctx == nil || s.featureApplying || s.featureCommitting || s.featurePreparationCommand == nil ||
		*s.featurePreparationCommand != issue || s.featurePreparationPlan == nil || s.adminMFARecoveryIssuePreparation == nil {
		return nil, identity.CommandBinding{}, w.fail(s.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return nil, identity.CommandBinding{}, w.fail(ctx, err)
	}
	binding, registration, _, err := w.FeatureScope(owner)
	c, plan := s.adminMFARecoveryIssuePreparation, s.featurePreparationPlan
	if err != nil || !adminMFARecoveryIssueSelected(&registration) || plan.belongsTo(c.registry) != nil ||
		plan.registry != s.registry || plan.binding != binding || plan.feature == nil || *plan.feature != registration ||
		!validAdminMFARecoveryIssueCommand(issue, plan.snapshot()) {
		return nil, identity.CommandBinding{}, w.fail(ctx, invalidWork())
	}
	return c, binding, nil
}

func (w Work) requireAdminMFARecoveryIssueResetHistory(ctx context.Context, c *Coordinator, issue identity.Command, binding identity.CommandBinding, reset identity.CommandID, successor uint64, cascade identity.CascadeID, generation uint64) error {
	field, fieldErr := AdminMFARecoveryIssueOriginalResetField(binding, reset, successor, cascade, generation)
	if fieldErr != nil || !adminMFARecoveryIssueOriginalResetMatches(issue, binding, field) {
		return w.fail(ctx, invalidWork())
	}
	// This existing reader is purpose-parameterized, same-Work, primary-key
	// bounded and rejects generated preparation modes. No second reader/pool
	// or current native reset configuration becomes historical authority.
	observed, err := w.readAdminMFAResetOriginalApproval(ctx, identity.CommandBinding{TenantID: binding.TenantID, CommandID: reset, OperationID: "identity.admin.mfa-reset"})
	if err != nil {
		return err
	}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.result)
		clear(observed.declaration)
	}()
	if observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	key, present := c.keys.retained[uint32(observed.fingerprintKeyVersion)]
	if !present || key == ([32]byte{}) {
		return w.fail(ctx, identity.UnavailableError{})
	}
	if err := validateAdminMFARecoveryIssueResetHistory(binding, reset, successor, cascade, generation, observed, key); err != nil {
		return w.fail(ctx, err)
	}
	if err := w.requireAdminMFARecoveryIssueResetCascade(ctx, binding, reset, successor, cascade, generation); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}

func adminMFARecoveryIssueOriginalResetMatches(command identity.Command, binding identity.CommandBinding, expected identity.FeatureField) bool {
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != adminMFARecoveryIssueOperation() {
		return false
	}
	for _, field := range spec.Fields {
		if field.Name == expected.Name {
			return field.Value.Kind == expected.Value.Kind && bytes.Equal(field.Value.Bytes, expected.Value.Bytes)
		}
	}
	return false
}

func validateAdminMFARecoveryIssueResetHistory(issue identity.CommandBinding, reset identity.CommandID, successor uint64, cascade identity.CascadeID, generation uint64, observed commandObservation, retainedKey [32]byte) error {
	deny := identity.ForbiddenError{}
	if _, err := AdminMFARecoveryIssueOriginalResetField(issue, reset, successor, cascade, generation); err != nil {
		return deny
	}
	if retainedKey == ([32]byte{}) || observed.retired || observed.state == nil || *observed.state != "committed" ||
		observed.class == nil || *observed.class != "committed" || observed.preparationProfile != nil || observed.declaration != nil ||
		len(observed.fingerprint) != 32 || bytes.Equal(observed.fingerprint, make([]byte, 32)) || observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return deny
	}
	binding, operation, err := decodeObservedScope(observed.scope)
	op := factorResetCascadeOperation()
	if err != nil || operation == nil || *operation != op || binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser ||
		binding.CommandID != reset || binding.TenantID != issue.TenantID || binding.UserID != issue.UserID || binding.RecordID != string(issue.UserID) {
		return deny
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	if err != nil || !validAdminMFARecoveryIssueResetPlan(plan, successor) {
		return deny
	}
	query := identity.RecoveryQuery{CommandID: reset, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID,
		ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	result, err := commandReceipt(query, observed, nil)
	if err != nil || result.Binding != binding || result.Outcome != identity.CommitOutcomeCommitted || result.AuditEventID == "" ||
		result.Feature == nil || *result.Feature != (identity.FeatureReceipt{Operation: op, BeforeVersion: successor - 1, AfterVersion: successor}) || result.Cascade == nil {
		return deny
	}
	c := result.Cascade
	if c.CascadeID != cascade || c.Generation != generation || c.Kind != identity.FactorResetCascade || c.TenantID != issue.TenantID || c.UserID != issue.UserID || c.AuthorityVersion != successor || c.IdentifierID != "" {
		return deny
	}
	return nil
}

func validAdminMFARecoveryIssueResetPlan(p CommandPlan, successor uint64) bool {
	if successor < 2 || len(p.Audits) != 1 {
		return false
	}
	a := p.Audits[0]
	if a.EventType != "identity.admin.mfa-reset" || a.SchemaVersion != 1 || a.EventIndex != 0 || a.BindingDigest == ([32]byte{}) ||
		a.RetentionClass != "protected" || a.RetentionPolicyVersion == 0 || !a.Required || a.RequiredRecordCount != 1 || a.MaxRecordBytes != 16384 || a.MaxAggregateBytes != 16384 {
		return false
	}
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	reg := FeatureRegistration{Contributor: native, Operation: factorResetCascadeOperation()}
	life := LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: successor - 1, AfterVersion: successor}
	want := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, native,
	}, Feature: &reg, SubjectType: "factor_authority", Lifecycle: &life, Audits: []AuditPlan{a}, Digest: p.Digest}
	return reflect.DeepEqual(p, want)
}

type adminMFARecoveryIssueResetCascade struct {
	user, command, operation, generation, authority, kind, dimension, event, manifest string
	commandKey                                                                        []byte
	identifier                                                                        *string
	schema                                                                            int64
}

func (c adminMFARecoveryIssueResetCascade) matches(issue identity.CommandBinding, reset identity.CommandID, successor, generation uint64) bool {
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(reset))
	return err == nil && len(key) == 16 && c.user == string(issue.UserID) && c.command == string(reset) && bytes.Equal(c.commandKey, key) &&
		c.operation == "identity.admin.mfa-reset" && c.generation == strconv.FormatUint(generation, 10) && c.authority == strconv.FormatUint(successor, 10) &&
		c.kind == "lifecycle.cascade.factor_reset" && c.dimension == "factor" && c.identifier == nil && c.event == "factor.reset.v1" && c.schema == 1 && c.manifest == "identity-lifecycle-consumers-v1"
}

func (w Work) requireAdminMFARecoveryIssueResetCascade(ctx context.Context, issue identity.CommandBinding, reset identity.CommandID, successor uint64, cascade identity.CascadeID, generation uint64) error {
	rows, err := w.Query(ctx, adminMFARecoveryIssueResetCascadeSQL, string(issue.TenantID), string(cascade))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return w.fail(ctx, err)
		}
		return w.fail(ctx, identity.ForbiddenError{})
	}
	var c adminMFARecoveryIssueResetCascade
	if err := rows.Scan(&c.user, &c.command, &c.commandKey, &c.operation, &c.generation, &c.authority, &c.kind, &c.dimension, &c.identifier, &c.event, &c.schema, &c.manifest); err != nil {
		return w.fail(ctx, err)
	}
	if rows.Next() {
		return w.fail(ctx, identity.UnavailableError{})
	}
	if err := rows.Err(); err != nil {
		return w.fail(ctx, err)
	}
	if !c.matches(issue, reset, successor, generation) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}

// Existing cascade primary key bounds the read. No pending-consumer predicate:
// actual reset commitment and original admission, not downstream completion,
// establish this prerequisite. Directory aggregate_version is not factor authority.
const adminMFARecoveryIssueResetCascadeSQL = `SELECT user_id,command_id,command_key,operation,generation::text,authority_version::text,
cascade_kind,authority_dimension,identifier_id,trigger_event_type,trigger_schema_version::bigint,manifest_version
FROM identity.status_cascades WHERE tenant_id=$1 AND cascade_id=$2 FOR SHARE`
