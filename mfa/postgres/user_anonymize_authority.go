package mfapostgres

import (
	"context"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// AdvanceUserAnonymizeFactor advances the target's existing native factor
// generation in the original anonymization Work. It retains active-factor
// counts, factor secrets and recovery material for the separate cleanup owner.
// The coordinator owns commit, rollback and replay; this function opens no
// transaction and grants no status or authentication authority.
//
// A completed no-row read is a no-op only under the native migration contract:
// TOTP factors directly reference factor_authorities (totpFactorSQL), OTP and
// security-key references do so through factor_references (factorReferenceSQL,
// otpFactorSQL), and recovery codes reference recovery sets with the same factor
// ancestry (recoverySetSQL). Native profiles do not issue trusted devices.
// Missing schema, failed reads and invalid or exhausted generations deny.
func AdvanceUserAnonymizeFactor(ctx context.Context, w kernel.UserAnonymizeAuthorityWork) error {
	if ctx == nil {
		return invalidAuthority()
	}
	spec, err := w.TargetFor("identity/mfa")
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, userAnonymizeFactorRootSQL, string(spec.Binding.TenantID), string(spec.Binding.UserID))
	if err != nil {
		return err
	}
	root, err := readUserAnonymizeFactorRoot(rows)
	if err != nil {
		return err
	}
	if root.presence == userAnonymizeFactorAbsent {
		return nil
	}
	n, err := w.Exec(ctx, userAnonymizeFactorAdvanceSQL,
		string(spec.Binding.TenantID), string(spec.Binding.UserID), strconv.FormatUint(root.version, 10), root.active)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

const userAnonymizeFactorRootSQL = `SELECT version::text,active_factors
FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`

const userAnonymizeFactorAdvanceSQL = `UPDATE identity_mfa.factor_authorities SET version=version+1
WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric AND active_factors=$4
AND version<18446744073709551615`

type userAnonymizeFactorPresence uint8

const (
	userAnonymizeFactorAbsent userAnonymizeFactorPresence = iota
	userAnonymizeFactorPresent
)

type userAnonymizeFactorRoot struct {
	presence userAnonymizeFactorPresence
	version  uint64
	active   int32
}

type userAnonymizeFactorRows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}

func readUserAnonymizeFactorRoot(rows userAnonymizeFactorRows) (userAnonymizeFactorRoot, error) {
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return userAnonymizeFactorRoot{}, identity.UnavailableError{}
		}
		return userAnonymizeFactorRoot{presence: userAnonymizeFactorAbsent}, nil
	}
	var version string
	var active int32
	if rows.Scan(&version, &active) != nil {
		return userAnonymizeFactorRoot{}, identity.UnavailableError{}
	}
	if rows.Next() || rows.Err() != nil {
		return userAnonymizeFactorRoot{}, identity.UnavailableError{}
	}
	return parseUserAnonymizeFactorRoot(version, active)
}

func parseUserAnonymizeFactorRoot(version string, active int32) (userAnonymizeFactorRoot, error) {
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil || v == 0 || strconv.FormatUint(v, 10) != version || active < 0 || active > 64 {
		return userAnonymizeFactorRoot{}, identity.UnavailableError{}
	}
	if v == math.MaxUint64 {
		return userAnonymizeFactorRoot{}, identity.ForbiddenError{}
	}
	return userAnonymizeFactorRoot{presence: userAnonymizeFactorPresent, version: v, active: active}, nil
}
