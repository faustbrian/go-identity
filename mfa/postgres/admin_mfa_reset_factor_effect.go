package mfapostgres

import (
	"context"
	"fmt"
	"math"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

type adminMFAResetEffectRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

// Every callback must borrow the original reset coordinator's same Work. No
// public constructor, Pool fallback or Work adapter exists until reset-specific
// approval admission, current actor rechecks and required participants exist.
type adminMFAResetFactorEffectStore struct {
	query func(context.Context, string, ...any) (adminMFAResetEffectRows, error)
	exec  func(context.Context, string, ...any) (int64, error)
}

type adminMFAResetEffectRow struct {
	id      string
	method  string
	state   int16
	version uint64
}

// This private plan/effect is provisional storage state, not approval, a commit
// receipt, a reset capability or permission to issue a session. The future owner
// must reserve original independent approval and hold native account/authority
// serialization and viable-recovery policy before staging. Every error must
// abort that same transaction; an ignored error cannot permit partial commit.
type adminMFAResetFactorEffect struct {
	command      identity.CommandBinding
	intent       mfa.AdminMFAResetIntent
	before       uint64
	activeBefore uint32
	factors      []adminMFAResetEffectRow
	recoverySets []adminMFAResetEffectRow
	devices      []adminMFAResetEffectRow
	// erasePendingSecurityKeys erases every pending security-key enrollment of
	// the account in one set-based statement under the authority lock; abandoned
	// enrollments are never purged, so no per-row bound may block the reset.
	erasePendingSecurityKeys bool
	// securityKeys are confirmed security-key factors the reset erases; their
	// protocol credentials are revoked through the WebAuthn participant.
	securityKeys []adminMFAResetSecurityKey
}

type adminMFAResetSecurityKey struct {
	factorID   string
	credential []byte
	rpID       string
}

func (adminMFAResetFactorEffect) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.adminMFAResetFactorEffect(redacted)"))
}

func (e adminMFAResetFactorEffect) validate() error {
	if e.intent.Validate() != nil {
		return invalidAuthority()
	}
	s := e.intent.Spec()
	if _, err := identity.ParseCommandID(string(e.command.CommandID)); err != nil || e.command.TenantID != s.TenantID || e.command.UserID != s.UserID || e.command.ActorID != s.AdministratorID || e.command.ActorKind != authorization.SubjectUser || e.command.OperationID != "identity.admin.mfa-reset" || e.before != s.ExpectedAuthorityVersion || e.before == 0 || e.before == math.MaxUint64 || e.activeBefore > 64 || len(e.factors) > 64 || len(e.recoverySets) > 64 || len(e.devices) > 100 {
		return invalidAuthority()
	}
	seen := make(map[string]bool)
	var selectedActive uint32
	for _, row := range e.factors {
		if !adminMFAResetEffectRowValid(row) || row.method != "totp" && row.method != "otp" || seen[row.id] {
			return invalidAuthority()
		}
		seen[row.id] = true
		if row.state == 2 {
			selectedActive++
		}
	}
	for _, key := range e.securityKeys {
		if _, err := identity.ParseCommandID(key.factorID); err != nil || seen[key.factorID] || len(key.credential) == 0 || len(key.credential) > 1023 || key.rpID == "" {
			return invalidAuthority()
		}
		seen[key.factorID] = true
		selectedActive++
	}
	if selectedActive > e.activeBefore {
		return invalidAuthority()
	}
	if s.Target == mfa.OneFactor {
		one := len(e.factors) == 1 && len(e.securityKeys) == 0 && e.factors[0].id == string(s.FactorID) ||
			len(e.factors) == 0 && len(e.securityKeys) == 1 && e.securityKeys[0].factorID == string(s.FactorID)
		if !one {
			return identity.ForbiddenError{}
		}
	} else if selectedActive != e.activeBefore {
		return identity.ForbiddenError{}
	}
	for _, group := range [][]adminMFAResetEffectRow{e.recoverySets, e.devices} {
		seen := make(map[string]bool)
		for _, row := range group {
			if !adminMFAResetEffectRowValid(row) || row.method != "" || seen[row.id] {
				return invalidAuthority()
			}
			seen[row.id] = true
		}
	}
	for _, row := range e.devices {
		if row.state != 2 {
			return invalidAuthority()
		}
	}
	return nil
}

func adminMFAResetEffectRowValid(row adminMFAResetEffectRow) bool {
	_, err := identity.ParseCommandID(row.id)
	return err == nil && (row.state == 1 || row.state == 2) && row.version != 0 && row.version != math.MaxUint64
}

// lockAdminMFAResetFactorEffect bounds every selected set before any mutation.
// The authority lock precedes deterministic native factor, recovery-set and
// trusted-device locks, matching existing native factor-management ownership.
// One selects exactly one live native factor. Native-all includes pending TOTP
// and OTP enrollments but denies any security-key reference rather than claiming
// WebAuthn/authenticator erasure. Historical revoked rows stay unchanged.
// The finite profile requires installed TOTP/OTP factor-management, recovery
// and trusted-device histories; missing optional tables are not empty state.
//
// With FactorProfiles.SecurityKeys selected, the unsupported guard is scoped to
// live security-key state instead of any immutable 'security-key' reference: a
// native-all reset locks and erases pending enrollments, so an abandoned or
// disabled enrollment no longer blocks recovery. Unselected owners keep the
// fail-closed reference guard and never read the optional storage.
func lockAdminMFAResetFactorEffect(ctx context.Context, store adminMFAResetFactorEffectStore, command identity.CommandBinding, intent mfa.AdminMFAResetIntent, profiles FactorProfiles) (adminMFAResetFactorEffect, error) {
	return lockAdminMFAResetFactorEffectKeys(ctx, store, command, intent, profiles, false)
}

// ErrAdminMFAResetSecurityKeyLimit refuses an administrative reset whose scope
// holds more than one confirmed security key. An account holds at most one
// security key until multi-key enrollment exists; more than one is refused
// rather than reset partially. It unwraps to identity.ForbiddenError.
var ErrAdminMFAResetSecurityKeyLimit error = adminMFAResetSecurityKeyLimitError{}

type adminMFAResetSecurityKeyLimitError struct{}

func (adminMFAResetSecurityKeyLimitError) Error() string {
	return "identity/mfa/postgres: administrative reset holds more than one security key"
}

func (adminMFAResetSecurityKeyLimitError) Unwrap() error { return identity.ForbiddenError{} }

// lockAdminMFAResetFactorEffectKeys additionally locks confirmed security-key
// factors in scope when the caller revokes their protocol credentials in the
// same Work. Without that ability a confirmed key denies the reset explicitly.
func lockAdminMFAResetFactorEffectKeys(ctx context.Context, store adminMFAResetFactorEffectStore, command identity.CommandBinding, intent mfa.AdminMFAResetIntent, profiles FactorProfiles, removals bool) (adminMFAResetFactorEffect, error) {
	if ctx == nil || store.query == nil || store.exec == nil || intent.Validate() != nil {
		return adminMFAResetFactorEffect{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return adminMFAResetFactorEffect{}, err
	}
	s := intent.Spec()
	// Validate exact scope before any SQL, without inventing authenticated
	// approval or assuming a generic self-service Work can select this command.
	e := adminMFAResetFactorEffect{command: command, intent: intent, before: s.ExpectedAuthorityVersion}
	if _, err := identity.ParseCommandID(string(command.CommandID)); err != nil || command.TenantID != s.TenantID || command.UserID != s.UserID || command.ActorID != s.AdministratorID || command.ActorKind != authorization.SubjectUser || command.OperationID != "identity.admin.mfa-reset" {
		return adminMFAResetFactorEffect{}, invalidAuthority()
	}
	args := []any{string(s.TenantID), string(s.UserID)}
	authoritySQL := adminMFAResetEffectAuthoritySQL
	if profiles.SecurityKeys {
		authoritySQL = adminMFAResetEffectSelectedAuthoritySQL
	}
	rows, err := store.query(ctx, authoritySQL, args...)
	if err != nil {
		return adminMFAResetFactorEffect{}, attemptStoreError(ctx, err)
	}
	var version string
	var active int32
	var unsupported bool
	if !rows.Next() {
		err := rows.Err()
		rows.Close()
		if err != nil {
			return adminMFAResetFactorEffect{}, attemptStoreError(ctx, err)
		}
		return adminMFAResetFactorEffect{}, identity.ForbiddenError{}
	}
	err = rows.Scan(&version, &active, &unsupported)
	extra, rowErr := rows.Next(), rows.Err()
	rows.Close()
	if err != nil || extra || rowErr != nil {
		return adminMFAResetFactorEffect{}, identity.UnavailableError{}
	}
	actual, err := strconv.ParseUint(version, 10, 64)
	if err != nil || actual != e.before || active < 0 || active > 64 || s.Target == mfa.AllFactors && unsupported {
		return adminMFAResetFactorEffect{}, identity.ForbiddenError{}
	}
	e.activeBefore = uint32(active)
	factor := ""
	if s.Target == mfa.OneFactor {
		factor = string(s.FactorID)
	}
	for _, selected := range []struct{ method, sql string }{{"totp", adminMFAResetEffectTOTPLockSQL}, {"otp", adminMFAResetEffectOTPLockSQL}} {
		items, err := lockAdminMFAResetEffectRows(ctx, store, selected.sql, append(append([]any(nil), args...), factor), 64, selected.method)
		if err != nil {
			return adminMFAResetFactorEffect{}, err
		}
		e.factors = append(e.factors, items...)
		if len(e.factors) > 64 {
			return adminMFAResetFactorEffect{}, identity.ForbiddenError{}
		}
	}
	if profiles.SecurityKeys {
		e.securityKeys, err = lockAdminMFAResetConfirmedSecurityKeys(ctx, store, append(append([]any(nil), args...), factor))
		if err != nil {
			return adminMFAResetFactorEffect{}, err
		}
		if len(e.securityKeys) > 0 && !removals || len(e.factors)+len(e.securityKeys) > 64 {
			return adminMFAResetFactorEffect{}, identity.ForbiddenError{}
		}
		if len(e.securityKeys) > 1 {
			return adminMFAResetFactorEffect{}, ErrAdminMFAResetSecurityKeyLimit
		}
	}
	// A reset that touches security keys, all-factor or one confirmed key,
	// erases every unconfirmed pending key of the account with it.
	e.erasePendingSecurityKeys = profiles.SecurityKeys && (s.Target == mfa.AllFactors || len(e.securityKeys) > 0)
	e.recoverySets, err = lockAdminMFAResetEffectRows(ctx, store, adminMFAResetEffectRecoveryLockSQL, args, 64, "")
	if err != nil {
		return adminMFAResetFactorEffect{}, err
	}
	e.devices, err = lockAdminMFAResetEffectRows(ctx, store, adminMFAResetEffectDeviceLockSQL, args, 100, "")
	if err != nil {
		return adminMFAResetFactorEffect{}, err
	}
	if err := e.validate(); err != nil {
		return adminMFAResetFactorEffect{}, err
	}
	return e, nil
}

func lockAdminMFAResetConfirmedSecurityKeys(ctx context.Context, store adminMFAResetFactorEffectStore, args []any) ([]adminMFAResetSecurityKey, error) {
	rows, err := store.query(ctx, adminMFAResetEffectConfirmedSecurityKeyLockSQL, args...)
	if err != nil {
		return nil, attemptStoreError(ctx, err)
	}
	defer rows.Close()
	var result []adminMFAResetSecurityKey
	for rows.Next() {
		if len(result) == 64 {
			return nil, identity.ForbiddenError{}
		}
		var key adminMFAResetSecurityKey
		if err := rows.Scan(&key.factorID, &key.credential, &key.rpID); err != nil {
			return nil, attemptStoreError(ctx, err)
		}
		result = append(result, key)
	}
	if err := rows.Err(); err != nil {
		return nil, attemptStoreError(ctx, err)
	}
	return result, nil
}

func lockAdminMFAResetEffectRows(ctx context.Context, store adminMFAResetFactorEffectStore, sql string, args []any, maximum int, method string) ([]adminMFAResetEffectRow, error) {
	rows, err := store.query(ctx, sql, args...)
	if err != nil {
		return nil, attemptStoreError(ctx, err)
	}
	defer rows.Close()
	var result []adminMFAResetEffectRow
	for rows.Next() {
		if len(result) == maximum {
			return nil, identity.ForbiddenError{}
		}
		row := adminMFAResetEffectRow{method: method}
		var version string
		if err := rows.Scan(&row.id, &row.state, &version); err != nil {
			return nil, attemptStoreError(ctx, err)
		}
		row.version, err = strconv.ParseUint(version, 10, 64)
		if err != nil || !adminMFAResetEffectRowValid(row) {
			return nil, identity.UnavailableError{}
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, attemptStoreError(ctx, err)
	}
	return result, nil
}

// stageAdminMFAResetFactorEffect mutates only the already locked exact native
// projection. It does not read current state into a new original, start/commit a
// transaction, recover history, invoke sessions or emit audit/cascade events.
// Replay/unknown must use the original coordinator journal, never stage again.
// The aggregate generation increment invalidates original native continuations
// and fresh factor proofs through their existing current-authority fences;
// retained proof/use history is not rewritten as fake self-service consumption.
// Recovery sets retire under existing native semantics; historical code digests
// and use attribution remain for original command recovery, never usable codes.
func stageAdminMFAResetFactorEffect(ctx context.Context, store adminMFAResetFactorEffectStore, effect adminMFAResetFactorEffect) error {
	if ctx == nil || store.exec == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if err := effect.validate(); err != nil {
		return err
	}
	b := effect.command
	var removedActive uint32
	for _, row := range effect.factors {
		sql := adminMFAResetEffectTOTPEraseSQL
		if row.method == "otp" {
			sql = adminMFAResetEffectOTPEraseSQL
		}
		if err := stageAdminMFAResetEffectRow(ctx, store, sql, b, row); err != nil {
			return err
		}
		if row.state == 2 {
			removedActive++
		}
	}
	for _, key := range effect.securityKeys {
		for _, sql := range []string{adminMFAResetEffectConfirmedSecurityKeyEraseSQL, adminMFAResetEffectPendingRowEraseSQL} {
			n, err := store.exec(ctx, sql, string(b.TenantID), string(b.UserID), key.factorID)
			if err != nil {
				return attemptStoreError(ctx, err)
			}
			if n != 1 {
				return identity.ConflictError{CommandID: b.CommandID}
			}
		}
		removedActive++
	}
	if effect.erasePendingSecurityKeys {
		// The factor authority row is locked by this Work, and every pending
		// security-key writer locks it first, so no pending row can be added or
		// confirmed concurrently. Their factor references remain. A command,
		// not a row query: Work row reads are budgeted, and abandoned
		// enrollments are unbounded.
		if _, err := store.exec(ctx, adminMFAResetEffectSecurityKeyEraseSQL, string(b.TenantID), string(b.UserID)); err != nil {
			return attemptStoreError(ctx, err)
		}
	}
	for _, row := range effect.recoverySets {
		if err := stageAdminMFAResetEffectRow(ctx, store, adminMFAResetEffectRecoveryRetireSQL, b, row); err != nil {
			return err
		}
	}
	for _, row := range effect.devices {
		if err := stageAdminMFAResetEffectRow(ctx, store, adminMFAResetEffectDeviceRevokeSQL, b, row); err != nil {
			return err
		}
	}
	n, err := store.exec(ctx, adminMFAResetEffectAdvanceSQL, string(b.TenantID), string(b.UserID), strconv.FormatUint(effect.before, 10), int32(effect.activeBefore), int32(effect.activeBefore-removedActive))
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if n != 1 {
		return identity.ConflictError{CommandID: b.CommandID}
	}
	return identity.CallerCause(ctx)
}

func stageAdminMFAResetEffectRow(ctx context.Context, store adminMFAResetFactorEffectStore, sql string, b identity.CommandBinding, row adminMFAResetEffectRow) error {
	n, err := store.exec(ctx, sql, string(b.TenantID), string(b.UserID), row.id, strconv.FormatUint(row.version, 10), row.state)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if n != 1 {
		return identity.ConflictError{CommandID: b.CommandID}
	}
	return nil
}

const adminMFAResetEffectAuthoritySQL = `SELECT a.version::text,a.active_factors,
EXISTS(SELECT 1 FROM identity_mfa.factor_references r WHERE r.tenant_id=a.tenant_id AND r.user_id=a.user_id AND r.method NOT IN('totp','otp'))
FROM identity_mfa.factor_authorities a WHERE a.tenant_id=$1 AND a.user_id=$2 FOR UPDATE OF a`

// The selected profile admits 'security-key' references: pending enrollments
// are erased by the reset. The method CHECK on factor_references admits only
// totp, otp and security-key, so this guard cannot fire for a known method; it
// fails closed if a future method is added without this owner learning it.
// A confirmed security key is denied by validate's active-factor count.
const adminMFAResetEffectSelectedAuthoritySQL = `SELECT a.version::text,a.active_factors,
EXISTS(SELECT 1 FROM identity_mfa.factor_references r WHERE r.tenant_id=a.tenant_id AND r.user_id=a.user_id AND r.method NOT IN('totp','otp','security-key'))
FROM identity_mfa.factor_authorities a WHERE a.tenant_id=$1 AND a.user_id=$2 FOR UPDATE OF a`

// Pending rows referenced by a confirmed factor are not pending: they are
// erased with their confirmed factor above, never by this set-based delete.
const adminMFAResetEffectSecurityKeyEraseSQL = `DELETE FROM identity_mfa.security_key_enrollments e WHERE e.tenant_id=$1 AND e.user_id=$2 AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id)`
const adminMFAResetEffectConfirmedSecurityKeyLockSQL = `SELECT f.factor_id,f.credential_id,e.rp_id FROM identity_mfa.security_key_factors f JOIN identity_mfa.security_key_enrollments e USING(tenant_id,user_id,factor_id) WHERE f.tenant_id=$1 AND f.user_id=$2 AND ($3='' OR f.factor_id=$3) ORDER BY f.factor_id LIMIT 65 FOR UPDATE OF f,e`
const adminMFAResetEffectConfirmedSecurityKeyEraseSQL = `DELETE FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`
const adminMFAResetEffectPendingRowEraseSQL = `DELETE FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`
const adminMFAResetEffectTOTPLockSQL = `SELECT factor_id,state,row_version::text FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state IN(1,2) AND ($3='' OR factor_id=$3) ORDER BY factor_id LIMIT 65 FOR UPDATE`
const adminMFAResetEffectOTPLockSQL = `SELECT factor_id,state,row_version::text FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state IN(1,2) AND ($3='' OR factor_id=$3) ORDER BY factor_id LIMIT 65 FOR UPDATE`
const adminMFAResetEffectRecoveryLockSQL = `SELECT set_id,state,row_version::text FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2 AND state IN(1,2) ORDER BY set_id LIMIT 65 FOR UPDATE`
const adminMFAResetEffectDeviceLockSQL = `SELECT device_id,2::smallint,version::text FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2 AND state='active' ORDER BY device_id LIMIT 101 FOR UPDATE`
const adminMFAResetEffectTOTPEraseSQL = `UPDATE identity_mfa.totp_factors SET state=3,label='',encrypted_secret=NULL,last_step=NULL,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND row_version=$4::numeric AND state=$5`
const adminMFAResetEffectOTPEraseSQL = `UPDATE identity_mfa.otp_factors SET state=3,label='',identifier_id=NULL,identifier_version=NULL,verification_version=NULL,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND row_version=$4::numeric AND state=$5`
const adminMFAResetEffectRecoveryRetireSQL = `UPDATE identity_mfa.recovery_sets SET state=3,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND set_id=$3 AND row_version=$4::numeric AND state=$5`

// Do not fabricate explicit self-service revocation attribution. The future
// reset owner records reset provenance in its own command/cascade participants.
const adminMFAResetEffectDeviceRevokeSQL = `UPDATE identity_mfa.trusted_devices SET state='revoked',version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND device_id=$3 AND version=$4::numeric AND state='active' AND $5::smallint=2`
const adminMFAResetEffectAdvanceSQL = `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=$5 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric AND active_factors=$4`
