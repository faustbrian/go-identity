package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// DeletionRequestState is a primary observation for freezing exact
// self-service deletion intent, not authorization or a stable snapshot.
// DeletionService rechecks every version under its user lock.
type DeletionRequestState struct {
	UserVersion, AuthorityVersion, PrivacyEpoch, LegalHoldVersion uint64
}

// Format redacts the observed versions.
func (DeletionRequestState) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.DeletionRequestState(redacted)"))
}

const deletionRequestStateSQL = `SELECT tenant_id,user_id,status,privacy_disposition,version::text,authority_version::text,privacy_epoch::text,legal_hold_version::text
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`

type deletionRequestStateRow struct {
	tenant, user, status, disposition, version, authority, epoch, hold string
}

// DeletionRequestState reads one exact subject on the configured primary.
// Invoke only after native session authentication. It performs no write,
// proof consumption or issuance; a concurrent change is refused by the
// DeletionService's exact-version admission.
func (r *Repository) DeletionRequestState(ctx context.Context, tenant identity.TenantID, user identity.UserID) (DeletionRequestState, error) {
	if r == nil || r.pool == nil || r.pool.Raw() == nil || ctx == nil || r.maximumDuration <= 0 || r.maximumDuration > time.Minute {
		return DeletionRequestState{}, identity.InvalidInputError{Field: "deletion_request_configuration"}
	}
	if err := (identity.User{TenantID: tenant, ID: user, Status: identity.StatusActive, Version: 1}).Validate(tenant); err != nil {
		return DeletionRequestState{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	var row deletionRequestStateRow
	err := r.pool.Raw().QueryRow(bounded, deletionRequestStateSQL, string(tenant), string(user)).Scan(
		&row.tenant, &row.user, &row.status, &row.disposition, &row.version, &row.authority, &row.epoch, &row.hold)
	if err != nil {
		return DeletionRequestState{}, absentDenied(readFailure(bounded, err))
	}
	if err := bounded.Err(); err != nil {
		return DeletionRequestState{}, readFailure(bounded, err)
	}
	return decodeDeletionRequestState(row, tenant, user)
}

func decodeDeletionRequestState(row deletionRequestStateRow, tenant identity.TenantID, user identity.UserID) (DeletionRequestState, error) {
	if row.tenant != string(tenant) || row.user != string(user) {
		return DeletionRequestState{}, identity.UnavailableError{}
	}
	var state DeletionRequestState
	for _, field := range []struct {
		text   string
		target *uint64
	}{{row.version, &state.UserVersion}, {row.authority, &state.AuthorityVersion}, {row.epoch, &state.PrivacyEpoch}, {row.hold, &state.LegalHoldVersion}} {
		value, err := strconv.ParseUint(field.text, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != field.text {
			return DeletionRequestState{}, identity.UnavailableError{}
		}
		*field.target = value
	}
	// An exhausted user, authority or privacy version cannot advance, so
	// the deletion it would admit is refused, not unavailable.
	if row.status != string(identity.StatusActive) || row.disposition != "idle" ||
		state.UserVersion == math.MaxUint64 || state.AuthorityVersion == math.MaxUint64 || state.PrivacyEpoch == math.MaxUint64 {
		return DeletionRequestState{}, identity.ForbiddenError{}
	}
	return state, nil
}

// absentDenied answers an absent subject as the definite refusal it is,
// not an outage.
func absentDenied(err error) error {
	if errors.Is(err, identity.ErrUserAbsent) {
		return identity.ForbiddenError{}
	}
	return err
}
