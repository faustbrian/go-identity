package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const prepareUserAnonymizeSQL = `SELECT status,version::text,authority_version::text,privacy_epoch::text,
 legal_hold_version::text,privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2`

// Prepare constructs a new original intent from one bounded primary target
// observation after current configured admission policy allows the exact
// distinct administrator, tenant and target. The caller must come from trusted
// backend authentication, not request fields. Retention and the consumer
// manifest come only from this service's immutable configuration.
//
// This read does not reserve a command, lock a target, issue a proof, establish
// freshness or authorize mutation. Retain the returned original through proof
// issuance and Request; never prepare it again to refresh historical intent or
// recover an earlier request. Request independently checks current authority,
// proof and target versions at its atomic mutation boundary. Missing/ineligible
// targets are Forbidden; corrupt state and storage failures are redacted.
func (s *UserAnonymizeService[Authentication]) Prepare(ctx context.Context, binding identity.CommandBinding, reason identity.PolicyReason, caller authorization.DecisionContext) (identity.Command, error) {
	if s == nil || s.owner == nil || s.owner.coordinator == nil || ctx == nil {
		return identity.Command{}, coordinatorError()
	}
	c := s.owner.coordinator
	if c.admissionPolicy == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return identity.Command{}, coordinatorError()
	}
	// Harmless placeholders let the existing constructor own the complete
	// structural validation before policy or SQL observes the target.
	spec := identity.UserAnonymizeCommandSpec{Binding: binding, Reason: reason,
		ExpectedUserVersion: 1, ExpectedAuthorityVersion: 1, ExpectedPrivacyEpoch: 1, ExpectedLegalHoldVersion: 1,
		RetentionPolicyVersion: s.owner.retention, ConsumerManifestSHA256: s.manifest}
	if _, err := identity.NewUserAnonymizeCommand(spec); err != nil {
		return identity.Command{}, err
	}
	if binding.ActorID == identity.ActorID(binding.UserID) {
		return identity.Command{}, identity.InvalidInputError{Field: "user_anonymize"}
	}
	if binding.PolicyVersion != c.admissionPolicy.PolicyVersion {
		return identity.Command{}, identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return identity.Command{}, readFailure(bounded, err)
	}
	allowed, err := authorizeCommandObservation(bounded, creationRecoveryQuery(binding), caller, c.admissionPolicy, true)
	if bounded.Err() != nil {
		return identity.Command{}, readFailure(bounded, bounded.Err())
	}
	if err != nil {
		return identity.Command{}, err
	}
	if !allowed {
		return identity.Command{}, identity.ForbiddenError{}
	}
	if c.pool == nil || c.pool.Raw() == nil {
		return identity.Command{}, identity.UnavailableError{}
	}
	var status, version, authority, privacy, hold, disposition string
	err = c.pool.Raw().QueryRow(bounded, prepareUserAnonymizeSQL, string(binding.TenantID), string(binding.UserID)).Scan(
		&status, &version, &authority, &privacy, &hold, &disposition)
	if bounded.Err() != nil {
		return identity.Command{}, readFailure(bounded, bounded.Err())
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.Command{}, identity.ForbiddenError{}
	}
	if err != nil {
		return identity.Command{}, readFailure(bounded, err)
	}
	if disposition != "idle" || status != string(identity.StatusActive) && status != string(identity.StatusSuspended) && status != string(identity.StatusBanned) {
		return identity.Command{}, identity.ForbiddenError{}
	}
	for _, field := range []struct {
		text  string
		value *uint64
	}{
		{version, &spec.ExpectedUserVersion}, {authority, &spec.ExpectedAuthorityVersion},
		{privacy, &spec.ExpectedPrivacyEpoch}, {hold, &spec.ExpectedLegalHoldVersion},
	} {
		number, err := strconv.ParseUint(field.text, 10, 64)
		if err != nil || strconv.FormatUint(number, 10) != field.text {
			return identity.Command{}, identity.UnavailableError{}
		}
		*field.value = number
	}
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		return identity.Command{}, identity.UnavailableError{}
	}
	return command, nil
}
