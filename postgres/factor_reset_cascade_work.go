package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// FactorResetCascadeConfig selects reviewed contracts, never running adapters
// or acknowledgements. PolicyVersion shares the existing tenant status-policy
// namespace; allocate a distinct version for this purpose-bound definition.
type FactorResetCascadeConfig struct {
	PolicyVersion     uint64
	MaximumDuration   time.Duration
	ConsumerContracts map[string]StatusConsumerContract
}

// FactorResetCascadePolicy freezes the exact six-consumer admission policy.
// Zero denies; possession grants neither reset permission nor Work custody.
type FactorResetCascadePolicy struct {
	policy *identifierRemovalCascadePolicy
}

func (FactorResetCascadePolicy) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.FactorResetCascadePolicy(redacted)"))
}

// FactorResetCascadePolicyField binds the selected pending consumer contracts,
// retention and policy version to the original reset command and keyed intent.
// It contains no consumer state or customer data and grants no Work authority.
func FactorResetCascadePolicyField(p FactorResetCascadePolicy) (identity.FeatureField, error) {
	if p.policy == nil {
		return identity.FeatureField{}, invalidFactorResetCascade()
	}
	digest := sha256.Sum256(cborMap(map[string][]byte{
		"profile": cborText("identity-admin-mfa-reset-cascade-policy-binding-v1"),
		"version": cborUint(p.policy.config.PolicyVersion),
		"policy":  cborBytes(p.policy.definition),
	}))
	return identity.FeatureField{Name: "mfa.reset.cascade-policy", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

func factorResetCascadePolicyMatches(command identity.Command, policy FactorResetCascadePolicy) bool {
	spec, ok := command.Feature()
	expected, err := FactorResetCascadePolicyField(policy)
	if !ok || err != nil {
		return false
	}
	for _, field := range spec.Fields {
		if field.Name == expected.Name {
			return field.Value.Kind == expected.Value.Kind && bytes.Equal(field.Value.Bytes, expected.Value.Bytes)
		}
	}
	return false
}

// NewFactorResetCascadePolicy retains owned contract fingerprints and the same
// bounded retention profile as existing identifier cascade policies. Its fixed
// registered reason is not the reset's sensitive free-text command reason.
func NewFactorResetCascadePolicy(c FactorResetCascadeConfig) (FactorResetCascadePolicy, error) {
	p, err := freezeIdentifierCascade(IdentifierRemovalCascadeConfig{
		PolicyVersion: c.PolicyVersion, Reasons: []string{"approved-administrative-reset"},
		MaximumDuration: c.MaximumDuration, ConsumerContracts: c.ConsumerContracts,
	}, "identity-factor-reset-policy-v1", identity.FactorResetConsumers())
	if err != nil {
		return FactorResetCascadePolicy{}, invalidFactorResetCascade()
	}
	return FactorResetCascadePolicy{policy: p}, nil
}

type factorResetCascadeProgress struct {
	command identity.Command
	receipt identity.FeatureReceipt
	policy  *identifierRemovalCascadePolicy
	// Shared cascade aggregate_version retains the original directory User.Version;
	// authority_version and the trigger's versions name the factor dimension.
	aggregateVersion uint64
	legalHold        bool
	legalHoldVersion uint64
	cascade          *identity.LifecycleCascadeAdmission
}

func invalidFactorResetCascade() error {
	return identity.InvalidInputError{Field: "factor_reset_cascade"}
}

func factorResetCascadeOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func factorResetCascadeActionValid(b identity.CommandBinding, registration FeatureRegistration, life LifecyclePlan, receipt identity.FeatureReceipt) bool {
	op := factorResetCascadeOperation()
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	return registration == (FeatureRegistration{Contributor: native, Operation: op}) &&
		b.ValidateFor(op) == nil && b.RecordID == string(b.UserID) && b.ActorKind == authorization.SubjectUser &&
		life.EventType == "factor.reset.v1" && life.EventIndex == 0 && life.BeforeVersion > 0 && life.BeforeVersion < math.MaxUint64 && life.AfterVersion == life.BeforeVersion+1 &&
		receipt == (identity.FeatureReceipt{Operation: op, BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion})
}

// RecordAdminMFAResetFactorAction records only the actual native reset owner's
// already-staged factor effect during its exact Apply. The owner must first
// reserve original independent approval and successfully stage the native factor
// action, then pass that action's original receipt here. A post-action authority
// read corroborates its exact version; this method does not perform that action,
// authenticate approval, grant permission, emit a cascade or commit Work.
// Target-user fences precede native factor locks in the owning coordinator.
func (w Work) RecordAdminMFAResetFactorAction(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, receipt identity.FeatureReceipt, policy FactorResetCascadePolicy) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registration, life, err := w.FeatureScope(owner)
	if err != nil || !factorResetCascadeActionValid(b, registration, life, receipt) || !factorResetCascadePolicyMatches(command, policy) ||
		w.state.factorResetCascade != nil || w.state.lifecycle == nil || w.state.lifecycle.record != nil || w.state.subjectType != "factor_authority" {
		return w.fail(ctx, invalidFactorResetCascade())
	}
	rows, err := w.Query(ctx, `SELECT u.status,u.version::text,u.legal_hold,u.legal_hold_version::text,a.version::text
FROM identity.users u JOIN identity_mfa.factor_authorities a ON a.tenant_id=u.tenant_id AND a.user_id=u.user_id
WHERE u.tenant_id=$1 AND u.user_id=$2 FOR SHARE OF u`, string(b.TenantID), string(b.UserID))
	if err != nil {
		return err
	}
	var status, aggregate, holdVersion, factorVersion string
	var hold bool
	valid := rows.Next() && rows.Scan(&status, &aggregate, &hold, &holdVersion, &factorVersion) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	userVersion, userErr := canonicalFactorResetVersion(aggregate)
	legalVersion, legalErr := canonicalFactorResetVersion(holdVersion)
	factor, factorErr := canonicalFactorResetVersion(factorVersion)
	if !valid || userErr != nil || legalErr != nil || factorErr != nil {
		return w.fail(ctx, identity.UnavailableError{})
	}
	if status != string(identity.StatusActive) || factor != receipt.AfterVersion {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	w.state.factorResetCascade = &factorResetCascadeProgress{command: command, receipt: receipt, policy: policy.policy, aggregateVersion: userVersion, legalHold: hold, legalHoldVersion: legalVersion}
	return nil
}

func canonicalFactorResetVersion(raw string) (uint64, error) {
	version, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != raw {
		return 0, invalidFactorResetCascade()
	}
	return version, nil
}

func factorResetCascadeEventValid(b identity.CommandBinding, life LifecyclePlan, event *StagedLifecycle) bool {
	return event != nil && event.ID == lifecycleEventID(b.CommandID, life.EventIndex) && event.CommandID == b.CommandID &&
		event.TenantID == b.TenantID && event.UserID == b.UserID && event.OperationID == b.OperationID &&
		event.EventType == "factor.reset.v1" && event.EventIndex == life.EventIndex && event.SubjectType == "factor_authority" && event.SubjectID == string(b.UserID) &&
		event.BeforeVersion == life.BeforeVersion && event.AfterVersion == life.AfterVersion && event.CascadeID == "" && event.CascadeGeneration == 0 && postgresExactTime(event.OccurredAt) && event.OccurredAt.Location() == time.UTC
}

// admitFactorResetCascade is coordinator-only, after original lifecycle staging
// and before journal terminalization. Every failure poisons the same Work. All
// rows, event linkage, native factors and affected sessions share one commit;
// every consumer remains pending, including missing native factor adapters.
func admitFactorResetCascade(ctx context.Context, w Work, command identity.Command, receipt identity.FeatureReceipt) error {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil {
		return w.fail(w.state.ctx, invalidFactorResetCascade())
	}
	p := w.state.factorResetCascade
	if p == nil || p.policy == nil || p.cascade != nil || p.receipt != receipt || p.command != command || w.state.feature == nil || w.state.lifecycle == nil || w.state.featureApplying || w.state.featureInvocation != nil {
		return w.fail(ctx, invalidFactorResetCascade())
	}
	b, life, event := w.state.binding, w.state.lifecycle.plan, w.state.lifecycle.record
	if !factorResetCascadeActionValid(b, *w.state.feature, life, receipt) || !factorResetCascadeEventValid(b, life, event) {
		return w.fail(ctx, invalidFactorResetCascade())
	}
	version := strconv.FormatUint(p.policy.config.PolicyVersion, 10)
	if _, err := w.Exec(ctx, `INSERT INTO identity.status_policies(tenant_id,policy_version,definition) VALUES($1,$2::numeric,$3) ON CONFLICT DO NOTHING`, string(b.TenantID), version, p.policy.definition); err != nil {
		return err
	}
	rows, err := w.Query(ctx, `SELECT definition FROM identity.status_policies WHERE tenant_id=$1 AND policy_version=$2::numeric FOR SHARE`, string(b.TenantID), version)
	if err != nil {
		return err
	}
	var retained []byte
	valid := rows.Next() && rows.Scan(&retained) == nil && !rows.Next() && rows.Err() == nil && bytes.Equal(retained, p.policy.definition)
	rows.Close()
	clear(retained)
	if !valid {
		return w.fail(ctx, identity.ConflictError{})
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	deadline := now.Add(p.policy.config.MaximumDuration)
	if !postgresExactTime(deadline) || !deadline.After(now) {
		return w.fail(ctx, invalidFactorResetCascade())
	}
	id, err := identity.NewCascadeID()
	if err != nil {
		return w.fail(ctx, identity.UnavailableError{})
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(key) != 16 {
		return w.fail(ctx, invalidFactorResetCascade())
	}
	count, err := w.Exec(ctx, factorResetCascadeInsertSQL, string(id), string(b.TenantID), string(b.UserID), string(b.CommandID), key, b.OperationID, version, strconv.FormatUint(receipt.AfterVersion, 10), strconv.FormatUint(p.aggregateVersion, 10), event.ID, now, deadline, p.legalHold, strconv.FormatUint(p.legalHoldVersion, 10))
	if err != nil {
		return err
	}
	if count != 1 {
		return w.fail(ctx, identity.ConflictError{})
	}
	cascade := identity.LifecycleCascadeAdmission{CascadeID: id, Generation: 1, Kind: identity.FactorResetCascade, TenantID: b.TenantID, UserID: b.UserID, AuthorityVersion: receipt.AfterVersion, ManifestVersion: "identity-lifecycle-consumers-v1", Status: identity.RevocationPending}
	for i, consumer := range identity.FactorResetConsumers() {
		contract := p.policy.config.ConsumerContracts[consumer]
		count, err := w.Exec(ctx, `INSERT INTO identity.status_consumers(tenant_id,cascade_id,ordinal,consumer_id,contract_version,contract_fingerprint,state) VALUES($1,$2,$3,$4,$5,$6,'pending')`, string(b.TenantID), string(id), int16(i), consumer, uint64(contract.Version), contract.Fingerprint[:])
		if err != nil {
			return err
		}
		if count != 1 {
			return w.fail(ctx, identity.ConflictError{})
		}
		cascade.Owners = append(cascade.Owners, identity.RevocationOwnerReceipt{Owner: consumer, Status: identity.RevocationPending})
	}
	if cascade.Validate(b) != nil {
		return w.fail(ctx, invalidFactorResetCascade())
	}
	p.cascade = &cascade
	event.CascadeID, event.CascadeGeneration = id, 1
	return nil
}

// recoverFactorResetCascade proves only absence of this owner's exact original
// admission under the coordinator's journal/tenant recovery fences. A retained
// row means Unknown, never Committed or a reconstructed/fresh cascade. The stored
// canonical journal receipt is the only success source; native MFA and session
// participants must separately prove absence of their effects before retry.
func recoverFactorResetCascade(ctx context.Context, recovery RecoveryWork) (RecoveryStatus, error) {
	if ctx == nil || recovery.usable() != nil || recovery.state.plan.feature == nil || recovery.state.plan.lifecycle == nil {
		return RecoveryUnknown, invalidFactorResetCascade()
	}
	b, err := recovery.Scope()
	if err != nil {
		return RecoveryUnknown, err
	}
	life := *recovery.state.plan.lifecycle
	receipt := identity.FeatureReceipt{Operation: factorResetCascadeOperation(), BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}
	if !factorResetCascadeActionValid(b, *recovery.state.plan.feature, life, receipt) || recovery.state.plan.subjectType != "factor_authority" {
		return RecoveryUnknown, invalidFactorResetCascade()
	}
	rows, err := recovery.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.status_cascades WHERE command_id=$1 AND tenant_id=$2 AND user_id=$3 AND operation=$4)`, string(b.CommandID), string(b.TenantID), string(b.UserID), b.OperationID)
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	var present bool
	if !rows.Next() || rows.Scan(&present) != nil || rows.Next() || rows.Err() != nil {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	if present {
		return RecoveryUnknown, nil
	}
	return RecoveryNotCommitted, nil
}

const factorResetCascadeInsertSQL = `INSERT INTO identity.status_cascades(cascade_id,tenant_id,user_id,command_id,command_key,operation,generation,manifest_version,policy_version,authority_version,aggregate_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state,cascade_kind,authority_dimension,identifier_id)
VALUES($1,$2,$3,$4,$5,$6,1,'identity-lifecycle-consumers-v1',$7::numeric,$8::numeric,$9::numeric,$10,'factor.reset.v1',1,$11,$12,$13,$14::numeric,'pending','lifecycle.cascade.factor_reset','factor',NULL)`
