package postgres

import (
	"context"
	"strings"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// userAnonymizeDeliveryStorage records which payload attribution owner tables
// are installed. An absent owner table attributes no payload of its kind to
// the user. Eraser indexes are not consulted: a payload an eraser cannot yet
// select still counts, so the consumer stays pending instead of claiming
// erasure it has not done.
type userAnonymizeDeliveryStorage struct {
	registrations, capabilities bool
}

const userAnonymizeDeliveryStorageSQL = `SELECT pg_catalog.to_regclass('identity.registration_bindings') IS NOT NULL,
 pg_catalog.to_regclass('public.capability_identity_one_use') IS NOT NULL`

// Each predicate names one attribution its eraser uses, but matches every
// state: a submitted or unknown message keeps its ciphertext until the
// expired erasers can remove it, and an in-flight one until it settles.

// The account-bound attribution of EraseQueued and EraseExpiredUncertain.
const userAnonymizeDeliveryResidualAccountSQL = `EXISTS (SELECT 1 FROM identity.delivery_intents d
 WHERE d.deployment=$1 AND d.tenant_id=$2 AND identity.delivery_binding_user(d.binding_aad) COLLATE "C"=$3::identity.directory_id
 AND identity.delivery_binding_user(d.binding_aad) IS NOT NULL AND d.ciphertext IS NOT NULL)`

// The native email/password signup attribution of EraseQueuedSignup and
// EraseExpiredUncertainSignup: the account's registration command.
const userAnonymizeDeliveryResidualSignupSQL = `EXISTS (SELECT 1 FROM identity.registration_bindings r
 JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=r.tenant_id AND d.command_purpose=r.purpose AND d.command_id=r.command_id
 WHERE r.tenant_id=$2 AND r.user_id=$3 AND r.purpose='identity.password.signup' AND d.effect_index=0 AND d.ciphertext IS NOT NULL)`

// The capability reset-origin attribution of EraseQueuedEmailReset and
// EraseExpiredUncertainEmailReset.
const userAnonymizeDeliveryResidualResetSQL = `EXISTS (SELECT 1 FROM public.capability_identity_one_use o
 JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=o.tenant_id AND d.command_id=o.origin_command_id
 WHERE o.tenant_id=$2 AND o.subject_id=$3 AND o.purpose='identity.password.reset-complete' AND o.origin_command_id IS NOT NULL
 AND d.command_purpose='identity.password.reset-request' AND d.effect_index=0 AND d.ciphertext IS NOT NULL)`

// The capability magic-link origin attribution of EraseQueuedMagicLink and
// EraseExpiredUncertainMagicLink.
const userAnonymizeDeliveryResidualMagicLinkSQL = `EXISTS (SELECT 1 FROM public.capability_identity_one_use o
 JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=o.tenant_id AND d.command_id=o.origin_command_id
 WHERE o.tenant_id=$2 AND o.subject_id=$3 AND o.purpose='identity.magic-link.consume' AND o.origin_command_id IS NOT NULL
 AND d.command_purpose='identity.magic-link.request' AND d.effect_index=0 AND d.ciphertext IS NOT NULL)`

// residualSQL builds one statement reporting whether any installed
// attribution still has an intent with ciphertext.
func (s userAnonymizeDeliveryStorage) residualSQL() string {
	checks := []string{userAnonymizeDeliveryResidualAccountSQL}
	if s.registrations {
		checks = append(checks, userAnonymizeDeliveryResidualSignupSQL)
	}
	if s.capabilities {
		checks = append(checks, userAnonymizeDeliveryResidualResetSQL, userAnonymizeDeliveryResidualMagicLinkSQL)
	}
	return "SELECT " + strings.Join(checks, " OR ")
}

// remains reports whether a payload attributable to the scope's user still
// holds ciphertext, in the transaction that would record the acknowledgement.
func (s *UserAnonymizeDeliveryCompletion) remains(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (bool, error) {
	var storage userAnonymizeDeliveryStorage
	if err := tx.QueryRow(ctx, userAnonymizeDeliveryStorageSQL).Scan(&storage.registrations, &storage.capabilities); err != nil {
		return false, userAnonymizeDeliveryCompletionFailure(ctx)
	}
	var remaining bool
	if err := tx.QueryRow(ctx, storage.residualSQL(), s.deployment, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil {
		return false, userAnonymizeDeliveryCompletionFailure(ctx)
	}
	return remaining, nil
}
