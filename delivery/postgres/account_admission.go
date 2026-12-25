package postgres

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
)

func requiresUserDeliveryAccount(binding identity.CommandBinding, intents []preparedIntent) bool {
	if binding.AnonymousFlowID != "" {
		return false
	}
	return slices.ContainsFunc(intents, func(intent preparedIntent) bool {
		return !intent.binding.NoOpEquivalent
	})
}

func allowsNewUserDelivery(status identity.Status, disposition string) bool {
	if disposition != "idle" {
		return false
	}
	switch status {
	case identity.StatusActive, identity.StatusSuspended, identity.StatusBanned:
		// This is a privacy fence, not recipient authorization. Linked
		// notice workflows retain their own blocked-account policy.
		return true
	default:
		return false
	}
}

// Hold the same account row that the kernel updates at privacy admission.
// FOR SHARE conflicts with those changes and lasts through the original Work
// commit. The nullable projection supports the base schema: once the optional
// privacy migration is present, its disposition is non-null.
const userDeliveryAdmissionSQL = `SELECT u.status,COALESCE(to_jsonb(u)->>'privacy_disposition','idle')
 FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2 FOR SHARE OF u`

func requireUserDeliveryAccount(ctx context.Context, w identitypostgres.Work, binding identity.CommandBinding) error {
	rows, err := w.Query(ctx, userDeliveryAdmissionSQL, string(binding.TenantID), string(binding.UserID))
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return delivery.ErrUnavailable
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return delivery.ErrUnavailable
		}
		return delivery.ErrForbidden
	}
	var status, disposition string
	if err := rows.Scan(&status, &disposition); err != nil || rows.Next() || rows.Err() != nil {
		return delivery.ErrUnavailable
	}
	if !allowsNewUserDelivery(identity.Status(status), disposition) {
		return delivery.ErrForbidden
	}
	return nil
}
