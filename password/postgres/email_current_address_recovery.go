package passwordpostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// CurrentAddressRequestRecover observes/reconciles the exact original challenge
// command under current disclosure policy. RecordID is the original old address,
// not the candidate. A committed result discloses no candidate/address versions
// and cannot attach anything, generate, resend or renew either proof. This uses
// only the existing journal and protected recovery owners; old proof/session are
// not recovery authority. Calls borrow the pool and honor MaximumDuration and
// earlier cancellation. Unknown remains unknown; every error is redacted.
func (s *EmailManagementService) CurrentAddressRequestRecover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out EmailCurrentAddressRequestResult, err error) {
	out.CommandID = q.CommandID
	if ctx == nil || s == nil || s.currentAddress == nil || q.OperationID != "identity.email.change-request" || q.ActorKind != authorization.SubjectUser || string(q.ActorID) != string(q.UserID) || q.UserID == "" || q.RecordID == "" || q.AnonymousFlowID != "" || q.LinkMode != 0 {
		return out, password.ErrPasswordWork
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer currentAddressRequestFailure(ctx, &err)
	p := &emailManagementPhase{service: s}
	c, _, err := s.coordinator(p)
	if err != nil {
		return out, err
	}
	result, err := c.RecoverFeatureCommand(ctx, q, caller)
	out.Outcome, out.RetryAfter = result.Outcome, result.RetryAfter
	if err == nil && result.Outcome == identity.CommitOutcomeCommitted && (result.Feature == nil || result.Feature.Operation != kernel.CurrentAddressChangeRequestOperation() || result.Feature.BeforeVersion == 0 || result.Feature.BeforeVersion != result.Feature.AfterVersion) {
		return EmailCurrentAddressRequestResult{CommandID: q.CommandID}, identity.ForbiddenError{}
	}
	return out, err
}
