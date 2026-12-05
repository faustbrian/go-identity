package postgres

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// CommittedSSOPreAuthIssue verifies a committed original native browser issue
// in this admitted session consumer's transaction. It returns only the exact
// anonymous binding needed to match the session adapter's atomic issuance
// digest. The adapter must independently verify that the original canonical
// browser record belongs to the admitted recipient and the SSO profile; an
// anonymous kernel command deliberately does not retain those fields.
// Held, changed or unresolved history yields no binding. This is not receipt
// disclosure, command reconciliation or authority to dispose of a record.
func (w UserAnonymizeSSORecoverySessionWork) CommittedSSOPreAuthIssue(ctx context.Context, command identity.CommandID, flow identity.PreAuthTransactionID, policyID string, policyVersion uint64) (binding identity.CommandBinding, err error) {
	s := w.state
	if w.Held() || s.ctx == nil || nilQueryDependency(s.tx) {
		return binding, identity.ForbiddenError{}
	}
	_, commandErr := identity.ParseCommandID(string(command))
	_, flowErr := identity.ParsePreAuthTransactionID(string(flow))
	if ctx == nil || commandErr != nil || flowErr != nil || string(command) == string(flow) || !queryScopeText(policyID) || policyVersion == 0 {
		return binding, identity.InvalidInputError{Field: "user_anonymize_sso_preauth_issue"}
	}
	if err := ctx.Err(); err != nil {
		return binding, readFailure(ctx, err)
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
		if err != nil {
			binding = identity.CommandBinding{}
		}
	}()
	if bounded.Err() != nil {
		return binding, readFailure(bounded, bounded.Err())
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(command))
	observed, readErr := readRecoveryObservation(bounded, s.tx, id)
	defer func() {
		clear(observed.scope)
		clear(observed.result)
		clear(observed.plan)
		clear(observed.fingerprint)
		clear(observed.declaration)
	}()
	if readErr != nil {
		if errors.Is(readErr, pgx.ErrNoRows) {
			return binding, identity.ForbiddenError{}
		}
		return binding, readFailure(bounded, readErr)
	}
	op := nativePreAuthIssueOperation()
	if observed.retired || observed.tenant != string(s.scope.TenantID) || observed.purpose != op.OperationID {
		return binding, identity.ForbiddenError{}
	}
	stored, feature, scopeErr := decodeObservedScope(observed.scope)
	if scopeErr != nil || feature == nil || *feature != op || stored.ValidateFor(op) != nil {
		return binding, identity.UnavailableError{}
	}
	if stored.ActorKind != authorization.SubjectServiceAccount || stored.PolicyID != policyID || stored.PolicyVersion != policyVersion {
		return binding, identity.ForbiddenError{}
	}
	query := identity.RecoveryQuery{CommandID: command, TenantID: s.scope.TenantID, AnonymousFlowID: string(flow), RecordID: string(flow),
		ActorID: stored.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID}
	result, receiptErr := commandReceipt(query, observed, nil)
	if receiptErr != nil {
		return binding, receiptErr
	}
	plan, _, planErr := observedCommandPlan(stored, feature, observed)
	if planErr != nil || plan.Feature == nil || *plan.Feature != (FeatureRegistration{Contributor: sessionSnapshotContributor(), Operation: op}) ||
		plan.SubjectType != "preauth_transaction" || plan.Lifecycle == nil || *plan.Lifecycle != (LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}) ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].EventType != op.OperationID || plan.Audits[0].SchemaVersion != 1 ||
		plan.Audits[0].RequiredRecordCount != 1 || plan.Audits[0].RetentionClass != "standard" {
		return binding, identity.UnavailableError{}
	}
	if result.Outcome == identity.CommitOutcomeInProgress {
		return binding, identity.InProgressError{CommandID: command, RetryAfter: result.RetryAfter}
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1 {
		return binding, identity.ForbiddenError{}
	}
	return result.Binding, nil
}
