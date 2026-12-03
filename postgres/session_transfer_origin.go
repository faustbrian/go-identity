package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// QuerySessionTransferOrigin returns the original committed generation's
// encrypted output only to the exact registered generation owner acting for
// a current transfer-consume decision. q names the original command, source
// user and session; its operation and caller are the present target action,
// not the source's historical admission. Trusted native composition must
// authenticate the proof's issuance origin before invoking this method and
// verify the decrypted exact target against the original browser flow.
//
// This read never renews evidence or executes either command. The returned
// ciphertext is a sensitive owned copy. Clear it after use and do not log it.
func (c *Coordinator) QuerySessionTransferOrigin(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, owner FeaturePreparationContributor) (binding identity.CommandBinding, wire []byte, generation uint64, err error) {
	if ctx == nil || c == nil || c.pool == nil || c.pool.Raw() == nil || c.registry == nil || c.commandRead == nil || c.queryPolicy == nil || !validCommandQueryPolicy(*c.queryPolicy) || c.maximumDuration <= 0 || c.maximumDuration > time.Minute || !validSessionTransferQuery(q) {
		return binding, nil, 0, invalidPreparation()
	}
	feature := SessionTransferGenerateRegistration()
	entry, e := c.registry.selectFeatureOperation(feature)
	if e != nil || !sameParticipant(entry.contributor, owner) {
		return binding, nil, 0, invalidPreparation()
	}
	ctx, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if ctx.Err() != nil {
			err = readFailure(ctx, ctx.Err())
		}
		if err != nil {
			clear(wire)
			binding, wire, generation = identity.CommandBinding{}, nil, 0
		}
	}()
	allowed, policyErr := c.authorizeCommandQuery(ctx, q, caller)
	observed, readErr := c.commandRead(ctx, q.CommandID)
	if policyErr != nil {
		return binding, nil, 0, identity.UnavailableError{}
	}
	if !allowed {
		return binding, nil, 0, identity.ForbiddenError{}
	}
	binding, original, err := sessionTransferOriginScope(q, observed, readErr)
	if err != nil {
		return binding, nil, 0, err
	}
	wire, generation, err = c.readFeaturePreparation(ctx, original, binding, feature, owner, observed)
	return binding, wire, generation, err
}

func validSessionTransferQuery(q identity.RecoveryQuery) bool {
	if _, err := identity.ParseCommandID(string(q.CommandID)); err != nil {
		return false
	}
	return q.OperationID == SessionTransferConsumeRegistration().Operation.OperationID && q.ActorKind == authorization.SubjectUser && string(q.ActorID) == string(q.UserID) &&
		q.LinkMode == 0 && q.AnonymousFlowID == "" && queryScopeText(string(q.TenantID)) && queryScopeText(string(q.UserID)) && queryScopeText(q.RecordID)
}

func sessionTransferOriginScope(q identity.RecoveryQuery, observed commandObservation, readErr error) (identity.CommandBinding, identity.RecoveryQuery, error) {
	if !validSessionTransferQuery(q) {
		return identity.CommandBinding{}, identity.RecoveryQuery{}, invalidPreparation()
	}
	op := SessionTransferGenerateRegistration().Operation
	q.OperationID = op.OperationID
	b, feature, err := commandObservationScope(q, observed, readErr)
	if err != nil {
		return identity.CommandBinding{}, identity.RecoveryQuery{}, err
	}
	if feature == nil || *feature != op {
		return identity.CommandBinding{}, identity.RecoveryQuery{}, identity.ForbiddenError{}
	}
	r, err := commandReceipt(q, observed, nil)
	if r.Outcome == identity.CommitOutcomeInvalid && err != nil {
		return identity.CommandBinding{}, identity.RecoveryQuery{}, err
	}
	if err != nil || r.Outcome != identity.CommitOutcomeCommitted {
		// Incomplete, denied and aborted origins are not target credentials.
		return identity.CommandBinding{}, identity.RecoveryQuery{}, identity.ForbiddenError{}
	}
	return b, q, nil
}

// RecoverSessionTransferConsumption returns only authorized original receipt
// metadata. It requires the complete authenticated original capability plan,
// not a bearer or an executable target cookie. Native callers must separately
// establish current disclosure authority; owning a command ID is not enough.
// The same proof correlation is required under the original recovery locks.
func (c *Coordinator) RecoverSessionTransferConsumption(ctx context.Context, q identity.RecoveryQuery, expected CapabilityPlan, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if !validSessionTransferQuery(q) || !validCapabilityConsumptionInput(expected) || string(expected.Purpose) != q.OperationID {
		return identity.CommandResult{}, invalidPlan()
	}
	if c == nil || ctx == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return identity.CommandResult{}, coordinatorError()
	}
	ctx, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	check := func(o commandObservation) error {
		b, feature, err := commandObservationScope(q, o, nil)
		if err != nil {
			return err
		}
		if feature == nil || *feature != SessionTransferConsumeRegistration().Operation {
			return identity.ForbiddenError{}
		}
		plan, _, err := observedCommandPlan(b, feature, o)
		if err != nil || !validSessionTransferConsumePlan(b, plan) {
			return identity.UnavailableError{}
		}
		if *plan.Capability != expected {
			return identity.ForbiddenError{}
		}
		return nil
	}
	r, err := c.queryCommandReceiptChecked(ctx, q, caller, check)
	if r.Feature == nil || err != nil || r.Outcome != identity.CommitOutcomeInProgress {
		return c.reconcileFeatureReceipt(ctx, q, r, err, check)
	}
	observed := r
	r, err = c.recoverCommandReceiptChecked(ctx, q, check)
	var denied identity.ForbiddenError
	if r.Outcome == identity.CommitOutcomeInvalid && errors.As(err, &denied) {
		return identity.CommandResult{}, err
	}
	if r.Outcome == identity.CommitOutcomeInvalid || r.Outcome == identity.CommitOutcomeUnknown {
		return featureOutcome(observed.Binding, &observed.Feature.Operation, identity.CommitOutcomeUnknown, 0), identity.UnknownCommitError{CommandID: q.CommandID}
	}
	return r, err
}
