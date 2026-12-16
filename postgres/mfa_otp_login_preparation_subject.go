package postgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type preparationRetentionSubjects struct {
	emailReset, mfaOTPLogin identity.UserID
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
