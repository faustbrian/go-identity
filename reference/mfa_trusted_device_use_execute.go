package reference

import (
	"context"
	"net/http"
	"reflect"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func deviceUseReceipt(id identity.CommandID, receipt identity.CommandResult) MFATrustedDeviceUseResult {
	return MFATrustedDeviceUseResult{Outcome: receipt.Outcome, Session: session.IssueResult{CommandID: id, CommitOutcome: receipt.Outcome, Replayed: receipt.Outcome == identity.CommitOutcomeCommitted, RetryAfter: receipt.RetryAfter}}
}

func (s *passwordTrustedDeviceUseService) TrustedDeviceUse(ctx context.Context, r MFATrustedDeviceUseRequest) (out MFATrustedDeviceUseResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidTrustedDeviceUse()
	}
	state := s.state()
	if state == nil || state.base == nil || state.effect == nil {
		return out, invalidTrustedDeviceUse()
	}
	ctx, stop := context.WithTimeout(ctx, state.base.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = MFATrustedDeviceUseResult{}, identity.UnavailableError{}
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			clearDeviceUseDelivery(&out)
		}
	}()
	input, err := s.readInput(ctx, r)
	if err != nil {
		return out, err
	}
	defer input.destroy()
	if input.historical != nil {
		return deviceUseReceipt(r.CommandID, *input.historical), input.historyError
	}
	p := &trustedDeviceUsePhase{state: state, request: r, input: input}
	p.metadata, err = state.devices.ReadTrustedDeviceCompletion(ctx, state.base.pool, r.TenantID, input.userID(), r.DeviceToken)
	if err != nil {
		return out, err
	}
	if p.metadata.FactorAuthorityVersion != input.scope.FactorVersion {
		return out, identity.ForbiddenError{}
	}
	if err = p.compose(); err != nil {
		return out, err
	}
	completion, err := p.completion()
	if err != nil {
		return out, err
	}
	p.mapped, p.counter, err = state.base.counters.PrepareMFACompletionCommandCounters(input.command, risk.Subject{Network: r.Network, User: string(input.userID())}, input.child, completion, time.Now().UTC().Truncate(time.Microsecond))
	if err != nil {
		return out, err
	}
	declaration, err := p.declaration()
	if err != nil {
		return out, err
	}
	plan, err := p.coordinator.PrepareMFATrustedDeviceFeaturePlanWithOriginal(input.command, p.mapped, declaration)
	if err != nil {
		return out, err
	}
	receipt, err := p.coordinator.ExecutePreparedMFATrustedDeviceFeature(ctx, input.command, p.mapped, plan)
	out = deviceUseReceipt(r.CommandID, receipt)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || p.prepared == (session.PreparedIssuance{}) || p.command == (identity.Command{}) {
		return out, err
	}
	record, ok := p.prepared.Session()
	if !ok {
		return out, identity.UnavailableError{}
	}
	p.delivery.command, p.delivery.receipt, p.delivery.record, p.delivery.deliverable = p.command, receipt, record, true
	bound, err := p.issuer.BindTrustedDevice(p.prepared, p.command)
	if err != nil {
		return out, err
	}
	out.Session, err = p.issuer.Issue(ctx, bound)
	if err != nil {
		return out, err
	}
	if out.Session.Token == (session.Token{}) {
		return out, identity.UnavailableError{}
	}
	out.CSRFToken, err = bound.CSRFToken()
	if err != nil {
		return out, err
	}
	if p.receipt.HasSuccessor() {
		device, token, releaseErr := p.receipt.Release(receipt)
		if releaseErr != nil {
			return out, releaseErr
		}
		out.TrustedDevice, err = mfa.NewTrustedDeviceCredential(token, device.ExpiresAt)
	}
	return out, err
}

func (s *passwordTrustedDeviceUseService) RecoverTrustedDeviceUse(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out MFATrustedDeviceUseResult, err error) {
	if ctx == nil || s == nil || s.state == nil || q.OperationID != "identity.mfa.trusted-device-use" || q.UserID != "" || q.RecordID != "" || caller.Validate() != nil {
		return out, invalidTrustedDeviceUse()
	}
	if _, err := identity.ParsePreAuthTransactionID(q.AnonymousFlowID); err != nil {
		return out, invalidTrustedDeviceUse()
	}
	state := s.state()
	if state == nil || state.base == nil {
		return out, invalidTrustedDeviceUse()
	}
	ctx, stop := context.WithTimeout(ctx, state.base.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = MFATrustedDeviceUseResult{}, identity.UnavailableError{}
		}
		clearDeviceUseDelivery(&out)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	p := &trustedDeviceUsePhase{state: state}
	if err = p.compose(); err != nil {
		return out, err
	}
	caller = caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(q.AnonymousFlowID)}
	receipt, err := p.coordinator.RecoverFeatureCommand(ctx, q, caller)
	if receipt.Feature != nil && receipt.Feature.Operation != trustedDeviceUseOperation() {
		return out, identity.UnavailableError{}
	}
	return deviceUseReceipt(q.CommandID, receipt), err
}

type trustedDeviceUseDelivery struct {
	command     identity.Command
	receipt     identity.CommandResult
	record      session.Session
	deliverable bool
}

func (p *trustedDeviceUseDelivery) ExecuteIssue(ctx context.Context, request session.IssueRequest) (session.IssueExecution, error) {
	if ctx == nil || p == nil || !p.deliverable || ctx.Err() != nil || p.receipt.Validate() != nil || p.receipt.Outcome != identity.CommitOutcomeCommitted {
		return session.IssueExecution{}, invalidTrustedDeviceUse()
	}
	command, record, ok := request.TrustedDeviceCommand()
	if !ok || command != p.command {
		return session.IssueExecution{}, invalidTrustedDeviceUse()
	}
	actual, err := sessionpg.TrustedDeviceCompletionSessionFields(record)
	expected, other := sessionpg.TrustedDeviceCompletionSessionFields(p.record)
	if err != nil || other != nil || !reflect.DeepEqual(actual, expected) {
		return session.IssueExecution{}, invalidTrustedDeviceUse()
	}
	p.deliverable = false
	return session.IssueExecution{Receipt: p.receipt, Session: p.record}, nil
}

func (*trustedDeviceUseDelivery) RecoverIssue(context.Context, session.IssueRequest) (session.IssueExecution, error) {
	return session.IssueExecution{}, identity.ForbiddenError{}
}

func clearDeviceUseDelivery(out *MFATrustedDeviceUseResult) {
	out.Session.Token = session.Token{}
	out.Session.Cookie = http.Cookie{}
	out.CSRFToken = session.CSRFToken{}
	out.TrustedDevice = mfa.TrustedDeviceCredential{}
}

var _ MFATrustedDeviceUseService = (*passwordTrustedDeviceUseService)(nil)
