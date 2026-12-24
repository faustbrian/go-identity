package postgres

import (
	"context"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordKernelObservation describes only the kernel-owned
// Password inputs and outputs in the caller's locked transaction. Zero with an
// error means unknown, never clearance.
type UserAnonymizePasswordKernelObservation uint8

const (
	// UserAnonymizePasswordKernelRemaining means at least one kernel-owned
	// Password preparation input or generated output for the user remains.
	UserAnonymizePasswordKernelRemaining UserAnonymizePasswordKernelObservation = iota + 1
	// UserAnonymizePasswordKernelClear means no attributable kernel-owned
	// Password payload for the user was found under the current admission.
	UserAnonymizePasswordKernelClear
	// UserAnonymizePasswordKernelHeld means the current hold prevented any
	// inspection; it is not clearance.
	UserAnonymizePasswordKernelHeld
)

// UserAnonymizePasswordKernelResidue is one kernel observation. Historical
// reports retained phone reset inputs in the tenant that SQL cannot attribute
// to a recipient (sealed before preparation provenance). Only the native
// Password owner's codec can decide whether any belongs to this user, so a
// caller must not treat Clear as clearance while Historical is set.
//
// Unattributed reports retained preparation of a reset-complete, phone
// reset-complete, email-OTP reset completion or admin password set command
// that did not commit, or the admin-keyed input of such an admin set. No
// replacement row ties these to a recipient, so a caller must not treat
// Clear as clearance while Unattributed is set.
type UserAnonymizePasswordKernelResidue struct {
	Observation  UserAnonymizePasswordKernelObservation
	Historical   bool
	Unattributed bool
}

// ObserveUserAnonymizePasswordKernelResidue observes every kernel-owned
// Password family for the admitted user: password-change inputs (through
// ObserveUserAnonymizePasswordChangeInput, whose observation migrations must be
// installed), generated change, reset, email-OTP reset and phone reset outputs
// linked through replacements, request-key mappings, Capability grants or
// registration bindings, signup outputs and inputs, and attributed phone reset
// request inputs. A family whose storage is not installed cannot hold data and
// is skipped. It reads live payload columns only, never a worker's progress or
// another generation's markers, and writes nothing. The caller owns a finite
// primary transaction, retains its admission locks through commit or rollback,
// and rolls back on error.
func ObserveUserAnonymizePasswordKernelResidue(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (UserAnonymizePasswordKernelResidue, error) {
	var zero UserAnonymizePasswordKernelResidue
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_kernel_residue"}
	if ctx == nil || tx == nil || selection.ID != passwordOutputConsumer {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readFailure(call, err)
	}
	if admission.Held {
		return UserAnonymizePasswordKernelResidue{Observation: UserAnonymizePasswordKernelHeld}, nil
	}
	change, err := ObserveUserAnonymizePasswordChangeInput(call, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	switch change {
	case UserAnonymizePasswordChangeInputObservationHeld:
		return UserAnonymizePasswordKernelResidue{Observation: UserAnonymizePasswordKernelHeld}, nil
	case UserAnonymizePasswordChangeInputObservationRemaining, UserAnonymizePasswordChangeInputObservationClear:
	default:
		return zero, identity.UnavailableError{}
	}
	signup, err := observeUserAnonymizeSignupMaterial(call, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if signup == userAnonymizeSignupMaterialHeld {
		return UserAnonymizePasswordKernelResidue{Observation: UserAnonymizePasswordKernelHeld}, nil
	}
	if signup != userAnonymizeSignupMaterialRemaining && signup != userAnonymizeSignupMaterialClear {
		return zero, identity.UnavailableError{}
	}
	var installed passwordResidueStorage
	var families bool
	if err := tx.QueryRow(call, passwordResidueStorageSQL).Scan(&families, &installed.credentialReplacements, &installed.phoneSubject, &installed.phoneSuppressed); err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !families {
		// Absent required storage is unknown, never an empty inventory.
		return zero, identity.UnavailableError{}
	}
	var remaining, historical, unattributed bool
	if err := tx.QueryRow(call, installed.residueSQL(), string(scope.TenantID), string(scope.UserID)).Scan(&remaining, &historical, &unattributed); err != nil || call.Err() != nil {
		// Scalar existence always returns one row. A scan failure is unknown,
		// never evidence of an empty inventory.
		return zero, readFailure(call, err)
	}
	result := UserAnonymizePasswordKernelResidue{Observation: UserAnonymizePasswordKernelClear, Historical: historical, Unattributed: unattributed}
	if remaining || change == UserAnonymizePasswordChangeInputObservationRemaining || signup == userAnonymizeSignupMaterialRemaining {
		result.Observation = UserAnonymizePasswordKernelRemaining
	}
	return result, nil
}

const passwordUnattributedPurposesSQL = `('identity.password.reset-complete','identity.phone.password-reset-complete','identity.otp.password-reset','identity.admin.user-password-set')`

const passwordUserKeyedRoutesSQL = `('identity.password.change','identity.password.set')`

// The optional provenance columns only narrow the historical probe; without
// them every phone reset input stays historical, which cannot clear.
//
// identity.credential_replacements is optional: every writer of an admin
// set or email-OTP reset replacement requires it (their migrations alter
// it), so where it is absent those families cannot hold data.
type passwordResidueStorage struct {
	credentialReplacements        bool
	phoneSubject, phoneSuppressed bool
}

const passwordResidueStorageSQL = `SELECT
 NOT EXISTS (SELECT 1 FROM (VALUES ('identity_password.replacements'),('public.capability_identity_one_use'),
  ('identity.request_key_mappings'),('identity.commands')) required(name)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=pg_catalog.to_regclass(required.name)
   AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity)),
 pg_catalog.to_regclass('identity.credential_replacements') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='identity.request_key_mappings'::pg_catalog.regclass
  AND a.attname='phone_reset_request_preparation_subject_id' AND a.attnum>0 AND NOT a.attisdropped),
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='identity.request_key_mappings'::pg_catalog.regclass
  AND a.attname='phone_reset_request_preparation_suppressed' AND a.attnum>0 AND NOT a.attisdropped)`

// residueSQL returns one row (remaining, historical, unattributed) for $1
// tenant and $2 user. Every probe is a live payload: a NULL ciphertext is erased whatever
// generation erased it, and erasure markers are never read.
func (s passwordResidueStorage) residueSQL() string {
	// Committed change, reset, phone reset and email-OTP reset outputs.
	probes := []string{`EXISTS(SELECT 1 FROM identity_password.replacements r
  JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(r.tenant_id,r.purpose,r.command_id)
  WHERE r.tenant_id=$1 AND r.user_id=$2 AND c.preparation_ciphertext IS NOT NULL)`}
	// The user's own keyed Password routes: change and first-password set.
	// Their outputs and inputs follow the user-actor
	// mapping whether or not a replacement was ever attached (aborted or
	// uncertain commands keep their preparation).
	probes = append(probes, `EXISTS(SELECT 1 FROM identity.request_key_mappings m
  JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
  WHERE m.tenant_id=$1 AND m.actor_kind='user' AND m.actor_id=$2 AND m.method='POST'
  AND m.route_id IN `+passwordUserKeyedRoutesSQL+` AND c.preparation_ciphertext IS NOT NULL)`,
		`EXISTS(SELECT 1 FROM identity.request_key_mappings
  WHERE tenant_id=$1 AND actor_kind='user' AND actor_id=$2 AND method='POST'
  AND route_id IN `+passwordUserKeyedRoutesSQL+` AND request_preparation_ciphertext IS NOT NULL)`)
	if s.credentialReplacements {
		// Committed replacements recorded by the kernel, including admin
		// password set, whose keyed input sits under the admin's actor.
		probes = append(probes, `EXISTS(SELECT 1 FROM identity.credential_replacements r
  JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(r.tenant_id,r.operation,r.command_key)
  WHERE r.tenant_id=$1 AND r.user_id=$2 AND c.preparation_ciphertext IS NOT NULL)`,
			`EXISTS(SELECT 1 FROM identity.credential_replacements r
  JOIN identity.request_key_mappings m ON (m.tenant_id,m.route_id,m.command_id)=(r.tenant_id,r.operation,r.command_key)
  WHERE r.tenant_id=$1 AND r.user_id=$2 AND m.request_preparation_ciphertext IS NOT NULL)`)
	}
	// Reset request outputs and grant-linked phone reset inputs follow the
	// grant issued to the user back to its originating command.
	probes = append(probes, `EXISTS(SELECT 1 FROM public.capability_identity_one_use g
  JOIN identity.commands c ON c.tenant_id=g.tenant_id
   AND c.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64')
  WHERE g.tenant_id=$1 AND g.subject_id=$2 AND g.origin_command_id IS NOT NULL
  AND (g.purpose,c.purpose) IN (('identity.password.reset-complete','identity.password.reset-request'),
   ('identity.otp.password-reset','identity.otp.send'),
   ('identity.phone.password-reset-complete','identity.phone.password-reset-request'))
  AND c.preparation_ciphertext IS NOT NULL)`,
		`EXISTS(SELECT 1 FROM public.capability_identity_one_use g
  JOIN identity.request_key_mappings m ON m.tenant_id=g.tenant_id
   AND m.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64')
  WHERE g.tenant_id=$1 AND g.subject_id=$2 AND g.origin_command_id IS NOT NULL
  AND g.purpose='identity.phone.password-reset-complete' AND m.route_id='identity.phone.password-reset-request'
  AND m.request_preparation_ciphertext IS NOT NULL)`)
	if s.phoneSubject {
		probes = append(probes, `EXISTS(SELECT 1 FROM identity.request_key_mappings
  WHERE tenant_id=$1 AND actor_kind='service-account' AND method='POST' AND route_id='identity.phone.password-reset-request'
  AND phone_reset_request_preparation_subject_id=$2 AND request_preparation_ciphertext IS NOT NULL)`)
	}
	// A phone reset input sealed without recipient provenance cannot be
	// attributed in SQL. A suppressed request (marker set) has no recipient.
	historical := `EXISTS(SELECT 1 FROM identity.request_key_mappings
  WHERE tenant_id=$1 AND actor_kind='service-account' AND method='POST' AND route_id='identity.phone.password-reset-request'
  AND request_preparation_ciphertext IS NOT NULL`
	if s.phoneSubject {
		historical += ` AND phone_reset_request_preparation_subject_id IS NULL`
	}
	if s.phoneSuppressed {
		historical += ` AND phone_reset_request_preparation_suppressed IS NOT TRUE`
	}
	historical += `)`
	// The orphan arm reads its tenant's range of the retained admin input
	// index (OFFSET 0 keeps the planner from flattening it into a global
	// command_id scan) and checks each input's command row.
	// Interim: completion and admin set commands that did not commit keep
	// their preparation with no recipient link. Any such row in the tenant
	// blocks clearance until terminal erasure and recipient provenance land.
	unattributed := `EXISTS(SELECT 1 FROM identity.commands
  WHERE tenant_id=$1 AND purpose IN ` + passwordUnattributedPurposesSQL + ` AND ` + uncommittedRetainedPreparationSQL + `)
 OR EXISTS(SELECT 1 FROM identity.commands c
  JOIN identity.request_key_mappings m ON m.command_id=c.command_id AND m.tenant_id=c.tenant_id AND m.route_id=c.purpose
  WHERE c.tenant_id=$1 AND ` + uncommittedAdminPasswordSetSQL + `
  AND m.method='POST' AND m.request_preparation_ciphertext IS NOT NULL)
 OR EXISTS(SELECT 1 FROM (SELECT tenant_id,route_id,command_id FROM identity.request_key_mappings
   WHERE tenant_id=$1 AND ` + adminPasswordSetRetainedInputSQL + ` ORDER BY tenant_id,command_id OFFSET 0) m
  WHERE NOT EXISTS(SELECT 1 FROM identity.commands c WHERE (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)))`
	return `SELECT ` + strings.Join(probes, "\n OR ") + `, ` + historical + `, ` + unattributed
}
