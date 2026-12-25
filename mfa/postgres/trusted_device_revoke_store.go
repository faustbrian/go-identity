package mfapostgres

import (
	"context"
	"encoding/base64"
	"math"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// TrustedDeviceRevocationResult permits at most 100 completed changes. Probe
// one additional row before mutation so an all-device selection never truncates.
const trustedDeviceRevokeMaximumRows = 100

type trustedDeviceRevokeRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type trustedDeviceRevokeQuery func(context.Context, string, ...any) (trustedDeviceRevokeRows, error)

type trustedDeviceRevokeStore struct {
	query trustedDeviceRevokeQuery
	exec  func(context.Context, string, ...any) (int64, error)
}

func trustedDeviceRevokeWorkStore(w kernel.Work) trustedDeviceRevokeStore {
	return trustedDeviceRevokeStore{query: trustedDeviceRevokeWorkQuery(w.Query), exec: w.Exec}
}

func trustedDeviceRevokeRecoveryQuery(w kernel.RecoveryWork) trustedDeviceRevokeQuery {
	return trustedDeviceRevokeWorkQuery(w.Query)
}

func trustedDeviceRevokeWorkQuery(query func(context.Context, string, ...any) (*kernel.WorkRows, error)) trustedDeviceRevokeQuery {
	return func(ctx context.Context, statement string, args ...any) (trustedDeviceRevokeRows, error) {
		return query(ctx, statement, args...)
	}
}

// stageTrustedDeviceRevokeRows borrows the caller's bounded Work and returns a
// provisional storage effect, never authentication or a commit receipt. The
// protected participant must first authenticate the original command, session
// and factor proof and hold the owner serialization also used by issuance.
// Ordered device locks and the revision compare do not replace that fence.
// Every error must abort the owning transaction; this helper never closes it.
func stageTrustedDeviceRevokeRows(ctx context.Context, store trustedDeviceRevokeStore, binding identity.CommandBinding, device mfa.TrustedDeviceID, now time.Time) (trustedDeviceRevokeEffect, error) {
	if store.query == nil || store.exec == nil {
		return trustedDeviceRevokeEffect{}, invalidAuthority()
	}
	effect, command, err := trustedDeviceRevokeStoreScope(ctx, binding, device)
	if err != nil {
		return trustedDeviceRevokeEffect{}, err
	}
	now = now.UTC()
	if !trustedDeviceIssueTime(now) {
		return trustedDeviceRevokeEffect{}, invalidAuthority()
	}
	effect, err = readTrustedDeviceRevokeHistory(ctx, store.query, effect, command)
	if err != nil || len(effect.Rows) != 0 {
		return effect, err
	}

	before, err := lockTrustedDeviceRevokeAuthority(ctx, store.query, binding)
	if err != nil {
		return trustedDeviceRevokeEffect{}, err
	}
	selected, err := lockTrustedDeviceRevokeRows(ctx, store.query, binding, device, now)
	if err != nil {
		return trustedDeviceRevokeEffect{}, err
	}
	effect.AuthorityBefore, effect.AuthorityAfter = before, before
	if len(selected) == 0 {
		return effect, nil
	}
	if before == math.MaxUint64 {
		return trustedDeviceRevokeEffect{}, invalidAuthority()
	}
	effect.AuthorityAfter, effect.Rows = before+1, selected
	if err := effect.validate(); err != nil {
		return trustedDeviceRevokeEffect{}, err
	}

	if err := advanceTrustedDeviceRevokeAuthority(ctx, store, effect); err != nil {
		return trustedDeviceRevokeEffect{}, err
	}
	ids := make([]string, len(selected))
	for i, row := range selected {
		ids[i] = string(row.DeviceID)
	}
	// effect.validate established canonical base64url IDs, which cannot contain
	// commas. One bounded scalar batch fits Work's closed parameter profile.
	affected, err := store.exec(ctx, trustedDeviceRevokeRowsUpdateSQL,
		string(binding.TenantID), string(binding.UserID), command, now,
		strconv.FormatUint(effect.AuthorityAfter, 10), strings.Join(ids, ","))
	if err != nil {
		return trustedDeviceRevokeEffect{}, attemptStoreError(ctx, err)
	}
	if affected != int64(len(selected)) {
		return trustedDeviceRevokeEffect{}, identity.UnavailableError{}
	}
	return effect, nil
}

// recoverTrustedDeviceRevokeRows observes only original immutable tombstones.
// It does not interpret journal state or authenticate original one/all selection;
// the coordinator owns both. In particular, one original row cannot distinguish
// all-with-one from explicit one. Missing history is only this store's no-effect
// observation, not proof that the whole command did not commit.
func recoverTrustedDeviceRevokeRows(ctx context.Context, query trustedDeviceRevokeQuery, binding identity.CommandBinding, device mfa.TrustedDeviceID) (trustedDeviceRevokeEffect, error) {
	if query == nil {
		return trustedDeviceRevokeEffect{}, invalidAuthority()
	}
	effect, command, err := trustedDeviceRevokeStoreScope(ctx, binding, device)
	if err != nil {
		return trustedDeviceRevokeEffect{}, err
	}
	return readTrustedDeviceRevokeHistory(ctx, query, effect, command)
}

func trustedDeviceRevokeStoreScope(ctx context.Context, binding identity.CommandBinding, device mfa.TrustedDeviceID) (trustedDeviceRevokeEffect, []byte, error) {
	if ctx == nil {
		return trustedDeviceRevokeEffect{}, nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return trustedDeviceRevokeEffect{}, nil, err
	}
	effect := trustedDeviceRevokeEffect{Binding: binding, DeviceID: device}
	if err := effect.validate(); err != nil {
		return trustedDeviceRevokeEffect{}, nil, err
	}
	command, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil || len(command) != 16 {
		return trustedDeviceRevokeEffect{}, nil, invalidAuthority()
	}
	return effect, command, nil
}

func readTrustedDeviceRevokeHistory(ctx context.Context, query trustedDeviceRevokeQuery, effect trustedDeviceRevokeEffect, command []byte) (trustedDeviceRevokeEffect, error) {
	rows, err := query(ctx, trustedDeviceRevokeHistorySQL,
		string(effect.Binding.TenantID), string(effect.Binding.UserID), command)
	if err != nil {
		return trustedDeviceRevokeEffect{}, attemptStoreError(ctx, err)
	}
	defer rows.Close()
	for rows.Next() {
		if len(effect.Rows) == trustedDeviceRevokeMaximumRows {
			return trustedDeviceRevokeEffect{}, invalidAuthority()
		}
		var device, version, originalRevision, currentRevision string
		if err := rows.Scan(&device, &version, &originalRevision, &currentRevision); err != nil {
			return trustedDeviceRevokeEffect{}, attemptStoreError(ctx, err)
		}
		afterVersion, err := strconv.ParseUint(version, 10, 64)
		if err != nil || afterVersion < 2 {
			return trustedDeviceRevokeEffect{}, invalidAuthority()
		}
		afterAuthority, err := strconv.ParseUint(originalRevision, 10, 64)
		if err != nil || afterAuthority == 0 {
			return trustedDeviceRevokeEffect{}, invalidAuthority()
		}
		currentAuthority, err := strconv.ParseUint(currentRevision, 10, 64)
		if err != nil || currentAuthority < afterAuthority {
			return trustedDeviceRevokeEffect{}, invalidAuthority()
		}
		if len(effect.Rows) == 0 {
			effect.AuthorityBefore, effect.AuthorityAfter = afterAuthority-1, afterAuthority
		} else if effect.AuthorityAfter != afterAuthority {
			return trustedDeviceRevokeEffect{}, invalidAuthority()
		}
		effect.Rows = append(effect.Rows, trustedDeviceRevokeRow{
			TenantID: effect.Binding.TenantID, UserID: effect.Binding.UserID,
			DeviceID: mfa.TrustedDeviceID(device), BeforeVersion: afterVersion - 1, AfterVersion: afterVersion,
		})
	}
	if err := rows.Err(); err != nil {
		return trustedDeviceRevokeEffect{}, attemptStoreError(ctx, err)
	}
	if err := effect.validate(); err != nil {
		return trustedDeviceRevokeEffect{}, err
	}
	return effect, nil
}

func lockTrustedDeviceRevokeAuthority(ctx context.Context, query trustedDeviceRevokeQuery, binding identity.CommandBinding) (uint64, error) {
	rows, err := query(ctx, trustedDeviceRevokeAuthoritySQL,
		string(binding.TenantID), string(binding.UserID))
	if err != nil {
		return 0, attemptStoreError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, attemptStoreError(ctx, err)
		}
		return 0, nil
	}
	var stored string
	if err := rows.Scan(&stored); err != nil {
		return 0, attemptStoreError(ctx, err)
	}
	if rows.Next() {
		return 0, invalidAuthority()
	}
	if err := rows.Err(); err != nil {
		return 0, attemptStoreError(ctx, err)
	}
	version, err := strconv.ParseUint(stored, 10, 64)
	if err != nil || version == 0 {
		return 0, invalidAuthority()
	}
	return version, nil
}

func lockTrustedDeviceRevokeRows(ctx context.Context, query trustedDeviceRevokeQuery, binding identity.CommandBinding, device mfa.TrustedDeviceID, now time.Time) ([]trustedDeviceRevokeRow, error) {
	statement := trustedDeviceRevokeAllActiveSQL
	args := []any{string(binding.TenantID), string(binding.UserID)}
	if device != "" {
		statement = trustedDeviceRevokeOneActiveSQL
		args = append(args, string(device))
	}
	rows, err := query(ctx, statement, args...)
	if err != nil {
		return nil, attemptStoreError(ctx, err)
	}
	defer rows.Close()
	var selected []trustedDeviceRevokeRow
	for rows.Next() {
		if len(selected) == trustedDeviceRevokeMaximumRows {
			return nil, invalidAuthority()
		}
		var id, version string
		var issuedAt time.Time
		if err := rows.Scan(&id, &version, &issuedAt); err != nil {
			return nil, attemptStoreError(ctx, err)
		}
		before, err := strconv.ParseUint(version, 10, 64)
		if err != nil || before == 0 || before == math.MaxUint64 || now.Before(issuedAt) {
			return nil, invalidAuthority()
		}
		selected = append(selected, trustedDeviceRevokeRow{
			TenantID: binding.TenantID, UserID: binding.UserID,
			DeviceID: mfa.TrustedDeviceID(id), BeforeVersion: before, AfterVersion: before + 1,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, attemptStoreError(ctx, err)
	}
	return selected, nil
}

func advanceTrustedDeviceRevokeAuthority(ctx context.Context, store trustedDeviceRevokeStore, effect trustedDeviceRevokeEffect) error {
	args := []any{string(effect.Binding.TenantID), string(effect.Binding.UserID), strconv.FormatUint(effect.AuthorityAfter, 10)}
	statement := trustedDeviceRevokeInitialAuthoritySQL
	if effect.AuthorityBefore != 0 {
		statement = trustedDeviceRevokeAdvanceAuthoritySQL
		args = append(args, strconv.FormatUint(effect.AuthorityBefore, 10))
	}
	affected, err := store.exec(ctx, statement, args...)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if affected != 1 {
		return identity.ConflictError{CommandID: effect.Binding.CommandID}
	}
	return nil
}

// History is selected by the whole original owner/command scope before the
// requested device is compared. Filtering by a changed target could hide other
// original tombstones and misclassify a committed multi-row effect as absent.
const trustedDeviceRevokeHistorySQL = `SELECT d.device_id,d.version::text,d.revocation_authority_version::text,COALESCE(a.version::text,'0')
FROM identity_mfa.trusted_devices d
LEFT JOIN identity_mfa.trusted_device_revocation_authorities a ON a.tenant_id=d.tenant_id AND a.user_id=d.user_id
WHERE d.tenant_id=$1 AND d.user_id=$2 AND d.state='revoked' AND d.revoked_command_id=$3 AND d.revoked_purpose='identity.mfa.trusted-device-revoke'
ORDER BY d.device_id LIMIT 101`

const trustedDeviceRevokeAuthoritySQL = `SELECT version::text FROM identity_mfa.trusted_device_revocation_authorities WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`

const trustedDeviceRevokeAllActiveSQL = `SELECT device_id,version::text,issued_at FROM identity_mfa.trusted_devices
WHERE tenant_id=$1 AND user_id=$2 AND state='active' ORDER BY device_id LIMIT 101 FOR UPDATE`

const trustedDeviceRevokeOneActiveSQL = `SELECT device_id,version::text,issued_at FROM identity_mfa.trusted_devices
WHERE tenant_id=$1 AND user_id=$2 AND state='active' AND device_id=$3 ORDER BY device_id LIMIT 101 FOR UPDATE`

const trustedDeviceRevokeInitialAuthoritySQL = `INSERT INTO identity_mfa.trusted_device_revocation_authorities(tenant_id,user_id,version)
VALUES($1,$2,$3::numeric) ON CONFLICT(tenant_id,user_id) DO NOTHING`

const trustedDeviceRevokeAdvanceAuthoritySQL = `UPDATE identity_mfa.trusted_device_revocation_authorities SET version=$3::numeric
WHERE tenant_id=$1 AND user_id=$2 AND version=$4::numeric`

const trustedDeviceRevokeRowsUpdateSQL = `UPDATE identity_mfa.trusted_devices
SET state='revoked',version=version+1,revoked_command_id=$3,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=$4,revocation_authority_version=$5::numeric
WHERE tenant_id=$1 AND user_id=$2 AND state='active' AND device_id=ANY(pg_catalog.string_to_array($6,','))`
