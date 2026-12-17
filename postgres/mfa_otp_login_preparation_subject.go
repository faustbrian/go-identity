package postgres

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type preparationRetentionSubjects struct {
	emailReset, mfaOTPLogin identity.UserID
	mfaActiveTOTP           identity.UserID
}

func (c *Coordinator) mfaOTPLoginPreparationSubject(q claimRequest, b identity.CommandBinding, declaration CommandPlan, profile int16) identity.UserID {
	if !c.trackMFAOTPLoginSubjects || profile != 4 || q.purpose != mfaOTPInputPurpose ||
		q.feature == nil || !mfaCompletionOperation(*q.feature) || q.feature.OperationID != q.purpose ||
		b.TenantID != q.tenant || b.CommandID != q.commandID || !validMFACompletionPlan(b, declaration) ||
		declaration.Feature.Operation != *q.feature {
		return ""
	}
	return declaration.MFACompletion.UserID
}

// Keep the subject lock ahead of the original journal and claim. The active
// lock and the exact still-current native admission both precede the commit
// that records the new declaration. Cleanup takes the same subject first.
func lockMFAOTPLoginPreparationSubject(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, subject identity.UserID) (bool, error) {
	var active int
	err := tx.QueryRow(ctx, lockActivePasswordPreparationUserSQL, string(tenant), string(subject)).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return false, nil
	}
	if err != nil || ctx.Err() != nil {
		return false, readFailure(ctx, err)
	}
	return true, nil
}

func requireMFAOTPLoginPreparationSubject(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, subject identity.UserID) error {
	if subject == "" {
		return nil
	}
	active, err := lockMFAOTPLoginPreparationSubject(ctx, tx, tenant, subject)
	if err != nil {
		return err
	}
	if !active {
		return identity.ForbiddenError{}
	}
	return nil
}

const freezeMFAOTPLoginPreparationSubjectSQL = `UPDATE identity.commands
 SET preparation_declaration=$4,mfa_direct_origin_subject_id=$5
 WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND preparation_profile=4
 AND preparation_declaration IS NULL AND preparation_started_generation IS NULL
 AND mfa_direct_origin_subject_id IS NULL`

// Private, closed selection: merely implementing this method grants no scope.
// The registered active-step-up owner supplies its authenticated original
// subject; its existing AdmitFeaturePreparation remains mandatory in the same
// start transaction before the new declaration/subject can be committed.
type activeTOTPPreparationSubjectSource interface {
	FeaturePreparationContributor
	FeaturePreparationSubject(identity.Command) (identity.UserID, error)
}

func activeTOTPSubjectRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.totp-verify", SchemaID: "mfa-totp-step-up", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

func (c *Coordinator) activeTOTPPreparationSubject(original identity.Command, q claimRequest, b identity.CommandBinding, declaration CommandPlan, profile int16, phase FeaturePreparationContributor) (identity.UserID, bool, error) {
	selected := activeTOTPSubjectRegistration()
	if c == nil || !c.trackMFAActiveTOTPSubjects || profile != 4 || declaration.Feature == nil || *declaration.Feature != selected {
		return "", false, nil
	}
	if c.registry == nil || q.feature == nil || *q.feature != selected.Operation || q.purpose != selected.Operation.OperationID ||
		q.source == nil || *q.source != original || q.tenant != b.TenantID || q.commandID != b.CommandID ||
		b.ValidateFor(selected.Operation) != nil || b.AnonymousFlowID != "" || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID) ||
		!queryScopeText(string(b.TenantID)) || !queryScopeText(string(b.UserID)) || declaration.SubjectType != "factor" ||
		declaration.CommandCounters == nil || declaration.MFACompletion != nil || declaration.MFAContinuation != nil || declaration.OTP != nil {
		return "", true, invalidPreparation()
	}
	spec, ok := original.Feature()
	entry, err := c.registry.selectFeatureOperation(selected)
	source, owned := phase.(activeTOTPPreparationSubjectSource)
	if !ok || spec.Binding != b || spec.Operation != selected.Operation || err != nil || !owned || !sameParticipant(entry.contributor, phase) {
		return "", true, invalidPreparation()
	}
	subject, err := source.FeaturePreparationSubject(original)
	if err != nil {
		return "", true, err
	}
	if subject != b.UserID || !queryScopeText(string(subject)) {
		return "", true, invalidPreparation()
	}
	return subject, true, nil
}

// Existing attribution is only compared, never derived from history or filled
// from a new invocation. NULL remains unknown even on a native original retry.
func checkActiveTOTPPreparationSubject(ctx context.Context, tx pgx.Tx, q claimRequest, subject identity.UserID) error {
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var stored *string
	if err := tx.QueryRow(ctx, `SELECT mfa_direct_origin_subject_id FROM identity.commands
 WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, id, string(q.tenant), q.purpose).Scan(&stored); err != nil {
		return readFailure(ctx, err)
	}
	if stored != nil && *stored != string(subject) {
		return identity.ConflictError{}
	}
	return nil
}

// This separate selection does not widen the OTP-only writer policy. Both use
// the same directory lock shape; their native admission and opt-ins are disjoint.
func lockActiveTOTPPreparationSubject(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, subject identity.UserID) (bool, error) {
	var active int
	err := tx.QueryRow(ctx, lockActivePasswordPreparationUserSQL, string(tenant), string(subject)).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return false, nil
	}
	if err != nil || ctx.Err() != nil {
		return false, readFailure(ctx, err)
	}
	return true, nil
}

func requireActiveTOTPPreparationSubject(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, subject identity.UserID) error {
	if subject == "" {
		return nil
	}
	active, err := lockActiveTOTPPreparationSubject(ctx, tx, tenant, subject)
	if err != nil {
		return err
	}
	if !active {
		return identity.ForbiddenError{}
	}
	return nil
}
