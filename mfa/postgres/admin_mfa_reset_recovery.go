package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// RecoverAdminMFAResetParticipant contributes only native noncommit evidence
// for this exact historical reset. A missing reserved approval association means
// this entirely same-Work participant left no committed effects. Any association
// or contradiction remains Unknown: it never manufactures a committed receipt.
// The sole coordinator must separately reconcile its session, cascade, audit,
// lifecycle and other participants before classifying the complete transaction.
//
// Requires the reserved-command partial unique index proposed alongside this
// unshipped schema before selection. Original approval/reservation associations
// must not be pruned without an authoritative retained-outcome owner. No current
// factor/session state, expiry or approval credential can replace this evidence.
// Reads use only the coordinator's bounded RecoveryWork; no Work, rows, pool,
// callback or transaction is retained and no repair or replay is performed.
func RecoverAdminMFAResetParticipant(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	return recoverAdminMFAResetParticipant(ctx, recoveryWorkStore(w.Query, nil).sql.query, binding, registration, life)
}

func recoverAdminMFAResetParticipant(ctx context.Context, query func(context.Context, string, []any, ...any) error, binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan) (kernel.RecoveryStatus, error) {
	if ctx == nil || query == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !adminMFAResetRecoveryScope(binding, registration, life) {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil || len(id) != 16 {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	var present bool
	err = query(ctx, adminMFAResetRecoveryReservationSQL, []any{string(binding.TenantID), id}, &present)
	if cause := identity.CallerCause(ctx); cause != nil {
		return kernel.RecoveryUnknown, cause
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return kernel.RecoveryNotCommitted, nil
	}
	if err != nil || !present {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryUnknown, nil
}

func adminMFAResetRecoveryScope(binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	op := adminMFAResetOperation()
	return registration == (kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}) &&
		binding.ValidateFor(op) == nil && binding.ActorKind == authorization.SubjectUser && binding.RecordID == string(binding.UserID) &&
		life.EventType == "factor.reset.v1" && life.EventIndex == 0 && life.BeforeVersion != 0 && life.BeforeVersion != math.MaxUint64 && life.AfterVersion == life.BeforeVersion+1
}

// Do not add expected user, factor version, approval ID or live state filters:
// a contradictory association for the original reset must not become absence.
// The partial unique tenant+reserved-command index bounds both hits and misses.
const adminMFAResetRecoveryReservationSQL = `SELECT true FROM identity_mfa.admin_reset_approvals
WHERE tenant_id=$1 AND reserved_command_id=$2 LIMIT 1`
