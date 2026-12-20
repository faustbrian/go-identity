package postgres

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// APIKeyDeletionAdmission binds one selected batch to the original committed
// deletion confirmation. It is correlation, not an independently usable grant.
// ActorID is the separately configured service principal, never the subject.
type APIKeyDeletionAdmission struct {
	Scope                                       DeletionCascadeScope
	Selection                                   DeletionConsumerSelection
	OriginalCommandID                           identity.CommandID
	UserVersion, AuthorityVersion, PrivacyEpoch uint64
	ActorID                                     identity.ActorID
}

func (APIKeyDeletionAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.APIKeyDeletionAdmission(redacted)"))
}

// APIKeyDeletionRevokeOperation is the closed native USER-key checkpoint, not
// ordinary human revocation or account finalization. Its original subject is
// always the pending user; canonical effects belong to the same coordinator.
func APIKeyDeletionRevokeOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.deletion-revoke", SchemaID: "apikey-deletion-revoke-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validAPIKeyDeletionAdmissionBinding(b identity.CommandBinding, f FeatureRegistration, l LifecyclePlan, x APIKeyDeletionAdmission) bool {
	_, originalErr := identity.ParseCommandID(string(x.OriginalCommandID))
	_, cascadeErr := identity.ParseCascadeID(string(x.Scope.CascadeID))
	return originalErr == nil && cascadeErr == nil && x.Scope.Generation == 1 && x.UserVersion > 0 && x.AuthorityVersion > 0 && x.PrivacyEpoch > 0 && x.ActorID != "" &&
		x.Selection.ID == "identity/apikey" && x.Selection.Contract.Version > 0 && x.Selection.Contract.Fingerprint != ([32]byte{}) && x.Selection.RetentionPolicyVersion > 0 &&
		f.Contributor == (ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey.deletion", Version: 1}) && f.Operation == APIKeyDeletionRevokeOperation() &&
		b.TenantID == x.Scope.TenantID && b.UserID == x.Scope.UserID && b.RecordID == string(x.Scope.UserID) && b.ActorKind == authorization.SubjectServiceAccount && b.ActorID == x.ActorID && b.CorrelationID == string(x.OriginalCommandID) &&
		b.OperationID == f.Operation.OperationID && b.SchemaID == f.Operation.SchemaID && b.SchemaVersion == 1 && b.AnonymousFlowID == "" &&
		l.EventType == "api_key.user_deletion_revoked.v1" && l.BeforeVersion != ^uint64(0) && l.AfterVersion == l.BeforeVersion+1
}

// RequireAPIKeyDeletionAdmission delegates only this closed feature's original
// generation fence to LockDeletionConsumerAdmission under the Work-owned SQL
// transaction. It exposes no transaction, does not mint a grant or checkpoint,
// and never advances the frozen pending user's versions. Holds remain pending;
// the native consumer must not mutate keys or acknowledge completion while held.
// Every failed live guard poisons Work, even if a contributor ignores the error.
func (w Work) RequireAPIKeyDeletionAdmission(ctx context.Context, p FeatureExecutionContributor, x APIKeyDeletionAdmission) (DeletionConsumerAdmission, error) {
	var zero DeletionConsumerAdmission
	if err := w.usable(); err != nil {
		return zero, err
	}
	if ctx == nil {
		return zero, w.fail(w.state.ctx, invalidWork())
	}
	b, f, l, err := w.FeatureScope(p)
	if err != nil || !validAPIKeyDeletionAdmissionBinding(b, f, l, x) || !validDeletionConsumer(ctx, x.Scope, x.Selection) {
		return zero, w.fail(ctx, invalidWork())
	}
	deadline, _ := w.state.ctx.Deadline()
	call, cancel := context.WithDeadline(ctx, deadline)
	stop := context.AfterFunc(w.state.ctx, cancel)
	defer cancel()
	defer stop()
	admission, err := LockDeletionConsumerAdmission(call, w.state.tx, x.Scope, x.Selection)
	if err != nil {
		return zero, w.fail(call, err)
	}
	if admission.CommandID != x.OriginalCommandID || admission.UserVersion != x.UserVersion || admission.AuthorityVersion != x.AuthorityVersion || admission.PrivacyEpoch != x.PrivacyEpoch {
		return zero, w.fail(ctx, identity.ConflictError{})
	}
	return admission, nil
}
