package postgres

import (
	"bytes"
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// SSORecoverySessionUseWork borrows the original protected primary Work. Its
// clock must sample primary time in that same transaction, after row locking;
// cached or caller-supplied time and autocommit handles are not permitted.
// The native owner supplies the actual coordinator command ID and must abort
// on every error. This interface itself does not authenticate that ownership.
type SSORecoverySessionUseWork[R SessionRows] interface {
	PreAuthWriter[R]
	DatabaseTime(context.Context) (time.Time, error)
}

// UseSSORecoverySession stages the one-use marker for an exact immutable
// recovery-only session, atomically with the native emergency disable. Install
// SSORecoverySessionUseMigrationSource first. It neither authenticates nor
// creates an ordinary session, changes original evidence, renews expiry, begins
// or closes Work, or journals a command. Every already-used record is Forbidden,
// including the same command; recover through CheckSSORecoverySessionUse and
// the owning coordinator instead of applying the operation again.
//
// Acquire higher-level command/policy locks before calling this helper. It
// acquires only the exact tenant/session update lock, held until Work closes,
// validates all physical columns and the canonical original under that lock,
// then samples primary time. The native owner must independently authenticate
// the original bearer, origin, CSRF and actor, fence current policy, and check
// original exclusive expiry again before final commit. No result is a renewed
// validity interval. Missing, unequal, expired or used records are Forbidden;
// corrupt markers/originals and storage failures are Unavailable, invalid
// arguments are InvalidInput, and cancellation/deadline remain classified.
func UseSSORecoverySession[R SessionRows](ctx context.Context, w SSORecoverySessionUseWork[R], c Config, expected session.SSORecoverySession, useCommand identity.CommandID) error {
	s, canonical, err := ssoRecoveryUseInput(ctx, w, c, expected, useCommand)
	if err != nil {
		return err
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	marker, err := readSSORecoveryUseMarker(bounded, w, c, s, true)
	if err != nil {
		return err
	}
	if err := requireSSORecoveryUseOriginal(bounded, w, c, s, canonical); err != nil {
		return err
	}
	if _, err := marker.validate(s); err != nil {
		return err
	}
	if marker.command != nil {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(bounded)
	if err != nil || bounded.Err() != nil {
		return readError(bounded, err)
	}
	if now.IsZero() || now.UTC().Year() < 1 || now.UTC().Year() > 9999 {
		return identity.UnavailableError{}
	}
	if now.Before(s.IssuedAt) || !now.Before(s.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	count, err := w.Exec(bounded, `UPDATE `+pgx.Identifier{c.Schema}.Sanitize()+`.sso_recovery_sessions SET used_at=$3,use_command_id=$4
 WHERE tenant_id=$1 AND session_id=$2 AND used_at IS NULL AND use_command_id IS NULL`,
		string(s.TenantID), string(s.SessionID), now.UTC().Format(storedTimeLayout), string(useCommand))
	return preAuthWriteResult(bounded, count, err)
}

// CheckSSORecoverySessionUse returns the original use time only when the exact
// immutable session and actual coordinator command match the retained marker.
// It is read-only historical evidence, not authentication, a fresh expiry check,
// permission or proof the owning command committed. Intact evidence remains
// readable after original expiry. Disposed payloads cannot serve this original
// comparison; use the original coordinator receipt for recovery. The caller
// must use its protected Work and final authority checks; this check never
// enables another Apply. It samples no clock and takes no lock.
// Missing, unused, unequal or differently owned records return Forbidden;
// corruption/storage returns Unavailable and invalid arguments InvalidInput.
func CheckSSORecoverySessionUse[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, expected session.SSORecoverySession, useCommand identity.CommandID) (time.Time, error) {
	s, canonical, err := ssoRecoveryUseInput(ctx, q, c, expected, useCommand)
	if err != nil {
		return time.Time{}, err
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	marker, err := readSSORecoveryUseMarker(bounded, q, c, s, false)
	if err != nil {
		return time.Time{}, err
	}
	if err := requireSSORecoveryUseOriginal(bounded, q, c, s, canonical); err != nil {
		return time.Time{}, err
	}
	usedAt, err := marker.validate(s)
	if err != nil {
		return time.Time{}, err
	}
	if marker.command == nil || *marker.command != string(useCommand) {
		return time.Time{}, identity.ForbiddenError{}
	}
	return usedAt, nil
}

func ssoRecoveryUseInput(ctx context.Context, q any, c Config, expected session.SSORecoverySession, command identity.CommandID) (session.SSORecoverySessionSpec, []byte, error) {
	invalid := func() (session.SSORecoverySessionSpec, []byte, error) {
		return session.SSORecoverySessionSpec{}, nil, identity.InvalidInputError{Field: "session_sso_recovery_use"}
	}
	if ctx == nil || nilSessionHandle(q) || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute {
		return invalid()
	}
	if _, err := identity.ParseCommandID(string(command)); err != nil {
		return invalid()
	}
	s, err := expected.Bindings()
	if err != nil {
		return invalid()
	}
	canonical, err := encodeSSORecoverySession(expected)
	if err != nil {
		return invalid()
	}
	return s, canonical, nil
}

type ssoRecoveryUseMarker struct {
	usedAt  *string
	command *string
}

func (m ssoRecoveryUseMarker) validate(s session.SSORecoverySessionSpec) (time.Time, error) {
	if m.usedAt == nil && m.command == nil {
		return time.Time{}, nil
	}
	if m.usedAt == nil || m.command == nil {
		return time.Time{}, identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(*m.command); err != nil {
		return time.Time{}, identity.UnavailableError{}
	}
	usedAt, err := time.Parse(storedTimeLayout, *m.usedAt)
	if err != nil || usedAt.UTC().Format(storedTimeLayout) != *m.usedAt || usedAt.Before(s.IssuedAt) || !usedAt.Before(s.ExpiresAt) {
		return time.Time{}, identity.UnavailableError{}
	}
	return usedAt, nil
}

func readSSORecoveryUseMarker[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, s session.SSORecoverySessionSpec, lock bool) (ssoRecoveryUseMarker, error) {
	if cause := identity.CallerCause(ctx); cause != nil {
		return ssoRecoveryUseMarker{}, readError(ctx, cause)
	}
	sql := `SELECT used_at,use_command_id FROM ` + pgx.Identifier{c.Schema}.Sanitize() + `.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`
	if lock {
		sql += ` FOR UPDATE`
	}
	rows, err := q.Query(ctx, sql, string(s.TenantID), string(s.SessionID))
	if err != nil {
		return ssoRecoveryUseMarker{}, readError(ctx, err)
	}
	if nilSessionHandle(rows) {
		return ssoRecoveryUseMarker{}, identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil || ctx.Err() != nil {
			return ssoRecoveryUseMarker{}, readError(ctx, err)
		}
		return ssoRecoveryUseMarker{}, identity.ForbiddenError{}
	}
	var marker ssoRecoveryUseMarker
	if err := rows.Scan(&marker.usedAt, &marker.command); err != nil {
		return ssoRecoveryUseMarker{}, readError(ctx, err)
	}
	if rows.Next() {
		return ssoRecoveryUseMarker{}, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil || ctx.Err() != nil {
		return ssoRecoveryUseMarker{}, readError(ctx, err)
	}
	return marker, nil
}

func requireSSORecoveryUseOriginal[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, s session.SSORecoverySessionSpec, expected []byte) error {
	original, err := ReadSSORecoverySession(ctx, q, c, s.TenantID, s.SessionID)
	if err != nil {
		return err
	}
	canonical, err := encodeSSORecoverySession(original)
	if err != nil {
		return identity.UnavailableError{}
	}
	if !bytes.Equal(expected, canonical) {
		return identity.ForbiddenError{}
	}
	return nil
}
