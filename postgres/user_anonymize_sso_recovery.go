package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSSORecoverySessionMatch contains just the structural facts on a
// retained recovery-only session. The caller must derive them from its verified
// native projection. They do not authenticate a caller or give grant authority.
type UserAnonymizeSSORecoverySessionMatch struct {
	OrganizationID      string
	ConsumeCommandID    identity.CommandID
	SessionID           identity.CommandID
	PreAuthID           identity.PreAuthTransactionID
	CapabilityID        string
	PolicyVersion       uint64
	CapabilityExpiresAt time.Time
}

func (m UserAnonymizeSSORecoverySessionMatch) valid() bool {
	if !queryScopeText(m.OrganizationID) || m.PolicyVersion == 0 || m.PolicyVersion == ^uint64(0) ||
		!postgresExactTime(m.CapabilityExpiresAt) || m.CapabilityExpiresAt.Nanosecond() != 0 {
		return false
	}
	if _, err := identity.ParseCommandID(string(m.ConsumeCommandID)); err != nil {
		return false
	}
	if _, err := identity.ParseCommandID(string(m.SessionID)); err != nil {
		return false
	}
	if _, err := identity.ParsePreAuthTransactionID(string(m.PreAuthID)); err != nil {
		return false
	}
	_, err := identity.ParseSubjectID(m.CapabilityID)
	return err == nil
}

// UserAnonymizeSSORecoverySessionWork verifies recovery-only session custody
// within the admitted session consumer's primary transaction and lifetime.
// Use serially; zero cannot read. It grants no mutation, authentication, receipt
// disclosure, recovery or acknowledgement authority.
type UserAnonymizeSSORecoverySessionWork struct {
	state *userAnonymizeSessionCommandState
}

// Format withholds the original recipient, transaction and lifetime.
func (UserAnonymizeSSORecoverySessionWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeSSORecoverySessionWork(redacted)"))
}

// MarshalJSON does not serialize borrowed native custody.
func (UserAnonymizeSSORecoverySessionWork) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LockUserAnonymizeSSORecoverySessions checks the exact admitted trigger,
// generation, frozen identity/session contract and live hold. It opens no
// transaction and does not read or change the recovery-session storage.
func LockUserAnonymizeSSORecoverySessions(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (UserAnonymizeSSORecoverySessionWork, error) {
	state, err := lockUserAnonymizeSessionCommand(ctx, tx, scope, selection, "user_anonymize_sso_recovery_sessions")
	return UserAnonymizeSSORecoverySessionWork{state: state}, err
}

// Held reports the locked hold. Zero fails closed as held.
func (w UserAnonymizeSSORecoverySessionWork) Held() bool { return w.state == nil || w.state.held }

// RequireCommittedConsume verifies the native SSO consume receipt and the
// exact original frozen intent for the admitted recipient. It uses no grant,
// checks no live session, and does not renew any time. A matching pending
// command reports InProgressError without reconciliation. Expired terminal
// history remains verifiable for disposal. Nothing is disclosed on success.
func (w UserAnonymizeSSORecoverySessionWork) RequireCommittedConsume(ctx context.Context, match UserAnonymizeSSORecoverySessionMatch) (err error) {
	s := w.state
	if w.Held() || s.ctx == nil || nilQueryDependency(s.tx) {
		return identity.ForbiddenError{}
	}
	if ctx == nil || !match.valid() {
		return identity.InvalidInputError{Field: "user_anonymize_sso_recovery_session"}
	}
	if err := ctx.Err(); err != nil {
		return readFailure(ctx, err)
	}
	bounded, cancel := context.WithCancel(s.ctx)
	if deadline, ok := ctx.Deadline(); ok {
		cancel()
		bounded, cancel = context.WithDeadline(s.ctx, deadline)
	}
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	defer func() {
		if ctx.Err() != nil {
			err = readFailure(ctx, ctx.Err())
		} else if s.ctx.Err() != nil {
			err = readFailure(s.ctx, s.ctx.Err())
		} else if bounded.Err() != nil {
			err = readFailure(bounded, bounded.Err())
		}
	}()
	if bounded.Err() != nil {
		return readFailure(bounded, bounded.Err())
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(match.ConsumeCommandID))
	observed, readErr := readRecoveryObservation(bounded, s.tx, id)
	defer func() {
		clear(observed.scope)
		clear(observed.result)
		clear(observed.plan)
		clear(observed.fingerprint)
		clear(observed.declaration)
	}()
	return requireObservedSSOBreakGlassConsume(s.scope, match, observed, readErr)
}

func requireObservedSSOBreakGlassConsume(scope UserAnonymizeCascadeScope, match UserAnonymizeSSORecoverySessionMatch, observed commandObservation, readErr error) error {
	if readErr != nil {
		if errors.Is(readErr, pgx.ErrNoRows) {
			return identity.ForbiddenError{}
		}
		return identity.UnavailableError{}
	}
	op := SSOBreakGlassConsumeOperation()
	if observed.retired || observed.tenant != string(scope.TenantID) || observed.purpose != op.OperationID {
		return identity.ForbiddenError{}
	}
	binding, feature, err := decodeObservedScope(observed.scope)
	if err != nil || feature == nil || *feature != op || !validSSOBreakGlassConsumeBinding(binding) {
		return identity.UnavailableError{}
	}
	// Historical service IDs may rotate. Take the actor only from the
	// canonical service-owned binding; the recipient and organization are
	// independently constrained by admission and the verified physical row.
	query := identity.RecoveryQuery{CommandID: match.ConsumeCommandID, TenantID: scope.TenantID, UserID: scope.UserID,
		ActorID: binding.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: match.OrganizationID}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil {
		return err
	}
	plan, _, err := observedCommandPlan(binding, feature, observed)
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != SSOBreakGlassConsumeDescriptor() ||
		plan.SubjectType != "organization" || plan.Lifecycle != nil || plan.Capability == nil || plan.SSOBreakGlassConsumption == nil {
		return identity.UnavailableError{}
	}
	intent := plan.SSOBreakGlassConsumption
	if intent.SessionID != match.SessionID || intent.PreAuthID != match.PreAuthID || intent.CapabilityID != match.CapabilityID ||
		intent.PolicyVersion != match.PolicyVersion || !plan.Capability.ExpiresAt.Equal(match.CapabilityExpiresAt) {
		return identity.ForbiddenError{}
	}
	if receipt.Outcome == identity.CommitOutcomeInProgress {
		return identity.InProgressError{CommandID: match.ConsumeCommandID, RetryAfter: receipt.RetryAfter}
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return identity.ForbiddenError{}
	}
	return nil
}
