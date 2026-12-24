package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

type oauthReauthenticationConsumptionRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type oauthReauthenticationConsumptionWork interface {
	Query(context.Context, string, ...any) (oauthReauthenticationConsumptionRows, error)
	Exec(context.Context, string, ...any) (int64, error)
	DatabaseTime(context.Context) (time.Time, error)
}

// The protected native owner must admit the exact current session, credential,
// link and MFA policy before calling this private leaf with its existing Work.
// It must keep that transaction through the protected mutation and commit
// checks. Reading or verifying a signed record alone grants no consumption.
func consumeOAuthReauthenticationRecord(ctx context.Context, w oauthReauthenticationConsumptionWork, schema string, binding identity.CommandBinding, record auth.SignedReauthenticationRecord, maximumAge time.Duration) error {
	origin, now, err := lockOAuthReauthenticationRecord(ctx, w, schema, binding, record, maximumAge)
	if err != nil {
		return err
	}
	return markLockedOAuthReauthenticationRecord(ctx, w, schema, binding, record, origin, now)
}

func markLockedOAuthReauthenticationRecord(ctx context.Context, w oauthReauthenticationConsumptionWork, schema string, binding identity.CommandBinding, record auth.SignedReauthenticationRecord, origin string, now time.Time) error {
	original, err := base64.RawURLEncoding.Strict().DecodeString(string(record.Proof.Proof.ID))
	if err != nil {
		return auth.ErrInvalidProof
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil {
		return identity.ForbiddenError{}
	}
	changed, err := w.Exec(ctx, oauthReauthenticationConsumeSQL(schema), string(record.Proof.Proof.ID), string(binding.TenantID), string(binding.UserID), command, binding.OperationID, now, original, origin)
	if err != nil {
		return err
	}
	if changed != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

// The pointer is immutable native producer provenance, not current authority.
// The caller must retain this same Work while authenticating the original RP
// binding and applying its current-owner checks; no historical pointer is
// invented for older proofs that were issued without one.
func lockOAuthReauthenticationRecord(ctx context.Context, w oauthReauthenticationConsumptionWork, schema string, binding identity.CommandBinding, record auth.SignedReauthenticationRecord, maximumAge time.Duration) (string, time.Time, error) {
	if ctx == nil || w == nil || maximumAge <= 0 || !rpSchemaName(schema) || binding.OperationID != "identity.password.set" || binding.TenantID == "" || binding.UserID == "" || record.Proof.Proof.Tenant != string(binding.TenantID) || record.Proof.Proof.Subject != string(binding.UserID) || record.Proof.Action != binding.OperationID {
		return "", time.Time{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(binding.CommandID)); err != nil || string(binding.CommandID) == string(record.Proof.Proof.ID) {
		return "", time.Time{}, identity.ForbiddenError{}
	}
	expected, err := encodeOAuthReauthenticationRecord(record)
	if err != nil {
		return "", time.Time{}, err
	}
	defer clear(expected)
	original, err := base64.RawURLEncoding.Strict().DecodeString(string(record.Proof.Proof.ID))
	if err != nil {
		return "", time.Time{}, auth.ErrInvalidProof
	}
	rows, err := w.Query(ctx, oauthReauthenticationLockSQL(schema), string(record.Proof.Proof.ID), string(binding.TenantID), string(binding.UserID), maximumOAuthReauthenticationRecordBytes, original)
	if err != nil {
		return "", time.Time{}, err
	}
	if !rows.Next() {
		rowErr := rows.Err()
		rows.Close()
		if rowErr != nil {
			return "", time.Time{}, rowErr
		}
		return "", time.Time{}, identity.ForbiddenError{}
	}
	var payload []byte
	var unused bool
	var origin *string
	scanErr := rows.Scan(&payload, &unused, &origin)
	defer clear(payload)
	extra := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return "", time.Time{}, rowErr
	}
	if scanErr != nil || extra {
		return "", time.Time{}, identity.UnavailableError{}
	}
	if !unused || !bytes.Equal(payload, expected) || origin == nil {
		return "", time.Time{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(*origin); err != nil {
		return "", time.Time{}, identity.ForbiddenError{}
	}
	// B3/M39 requires the original signed expiry, including time spent waiting
	// for another consumer's row lock. DatabaseTime uses the caller transaction's
	// authoritative clock; a retry cannot renew this evidence.
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	// The proof was issued at the provider's authentication time, admitted on
	// the application clock; judge it at the latest of database time and that.
	at, err := identity.DeadlineInstant(now, record.Proof.Proof.IssuedAt)
	if err != nil || !at.Before(record.Proof.Proof.ExpiresAt) || at.Sub(record.Proof.Proof.IssuedAt) >= maximumAge {
		return "", time.Time{}, identity.ForbiddenError{}
	}
	return *origin, now, nil
}

func oauthReauthenticationLockSQL(schema string) string {
	return `SELECT CASE WHEN octet_length(p.record)<=$4 THEN p.record ELSE ''::bytea END,
 p.consumed_command_id IS NULL AND p.consumed_purpose IS NULL AND p.consumed_at IS NULL,
 p.origin_transaction_id
FROM ` + rpQuotedSchema(schema) + `.reauthentication_records p
JOIN identity.commands c USING(tenant_id,purpose,command_id)
WHERE p.proof_id=$1 AND p.tenant_id=$2 AND p.user_id=$3
 AND p.command_id=$5 AND p.purpose='identity.oauth.reauthenticate' AND c.state='committed'
FOR UPDATE OF p`
}

func oauthReauthenticationConsumeSQL(schema string) string {
	return `UPDATE ` + rpQuotedSchema(schema) + `.reauthentication_records
SET consumed_command_id=$4,consumed_purpose=$5,consumed_at=$6
WHERE proof_id=$1 AND tenant_id=$2 AND user_id=$3
 AND command_id=$7 AND purpose='identity.oauth.reauthenticate'
 AND origin_transaction_id=$8
 AND consumed_command_id IS NULL AND consumed_purpose IS NULL AND consumed_at IS NULL`
}
