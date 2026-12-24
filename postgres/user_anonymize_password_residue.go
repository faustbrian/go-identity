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
type UserAnonymizePasswordKernelResidue struct {
	Observation UserAnonymizePasswordKernelObservation
	Historical  bool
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
	var installed passwordResidueStorage
	if err := tx.QueryRow(call, passwordResidueStorageSQL).Scan(&installed.replacements, &installed.grants, &installed.registrations, &installed.phoneSubject, &installed.phoneSuppressed); err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	var remaining, historical bool
	if err := tx.QueryRow(call, installed.residueSQL(), string(scope.TenantID), string(scope.UserID)).Scan(&remaining, &historical); err != nil || call.Err() != nil {
		// Scalar existence always returns one row. A scan failure is unknown,
		// never evidence of an empty inventory.
		return zero, readFailure(call, err)
	}
	result := UserAnonymizePasswordKernelResidue{Observation: UserAnonymizePasswordKernelClear, Historical: historical}
	if remaining || change == UserAnonymizePasswordChangeInputObservationRemaining {
		result.Observation = UserAnonymizePasswordKernelRemaining
	}
	return result, nil
}

type passwordResidueStorage struct {
	replacements, grants, registrations bool
	phoneSubject, phoneSuppressed       bool
}

const passwordResidueStorageSQL = `SELECT
 pg_catalog.to_regclass('identity_password.replacements') IS NOT NULL,
 pg_catalog.to_regclass('public.capability_identity_one_use') IS NOT NULL,
 pg_catalog.to_regclass('identity.registration_bindings') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='identity.request_key_mappings'::pg_catalog.regclass
  AND a.attname='phone_reset_request_preparation_subject_id' AND a.attnum>0 AND NOT a.attisdropped),
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='identity.request_key_mappings'::pg_catalog.regclass
  AND a.attname='phone_reset_request_preparation_suppressed' AND a.attnum>0 AND NOT a.attisdropped)`

// residueSQL returns one row (remaining, historical) for $1 tenant and $2
// user. Every probe is a live payload: a NULL ciphertext is erased whatever
// generation erased it, and erasure markers are never read.
func (s passwordResidueStorage) residueSQL() string {
	probes := []string{`false`}
	if s.replacements {
		// Committed change, reset, phone reset and email-OTP reset outputs.
		probes = append(probes, `EXISTS(SELECT 1 FROM identity_password.replacements r
  JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(r.tenant_id,r.purpose,r.command_id)
  WHERE r.tenant_id=$1 AND r.user_id=$2 AND c.preparation_ciphertext IS NOT NULL)`)
	}
	// Password-change outputs not yet attached to a replacement (aborted
	// custody) are linked by the user's own keyed request.
	probes = append(probes, `EXISTS(SELECT 1 FROM identity.request_key_mappings m
  JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
  WHERE m.tenant_id=$1 AND m.actor_kind='user' AND m.actor_id=$2 AND m.method='POST'
  AND m.route_id='identity.password.change' AND c.preparation_ciphertext IS NOT NULL)`)
	if s.grants {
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
	}
	if s.registrations {
		probes = append(probes, `EXISTS(SELECT 1 FROM identity.registration_bindings b
  JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(b.tenant_id,b.purpose,b.command_id)
  WHERE b.tenant_id=$1 AND b.user_id=$2 AND c.preparation_ciphertext IS NOT NULL)`,
			`EXISTS(SELECT 1 FROM identity.registration_bindings b
  JOIN identity.request_key_mappings m ON m.tenant_id=b.tenant_id AND m.command_id=b.command_id AND m.route_id=b.purpose
  WHERE b.tenant_id=$1 AND b.user_id=$2 AND m.request_preparation_ciphertext IS NOT NULL)`)
	}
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
	return `SELECT ` + strings.Join(probes, "\n OR ") + `, ` + historical
}
