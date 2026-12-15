package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func providerAccessTokenRecoveryQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *providerAccessTokenPhase) history(ctx context.Context, coordinator *kernel.Coordinator) (identity.CommandResult, bool, error) {
	b := p.input.binding()
	caller := p.caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}
	query := providerAccessTokenRecoveryQuery(b)
	observed, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return identity.CommandResult{}, false, err
	}
	if observed.Absent {
		return identity.CommandResult{}, true, nil
	}
	if observed.Record.Binding != b || observed.Record.Feature == nil || *observed.Record.Feature != kernel.OAuthAccountAccessTokenRegistration().Operation {
		return identity.CommandResult{}, false, identity.UnavailableError{}
	}
	receipt, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
	return receipt, false, err
}

func validateProviderAccessTokenReceipt(input providerAccessTokenInput, receipt identity.CommandResult) error {
	b := input.binding()
	if receipt.Binding != b || receipt.Feature == nil || receipt.Feature.Operation != kernel.OAuthAccountAccessTokenRegistration().Operation {
		return identity.UnavailableError{}
	}
	switch receipt.Outcome {
	case identity.CommitOutcomeCommitted:
		if receipt.Validate() != nil || receipt.Feature.BeforeVersion != input.GrantVersion || receipt.Feature.AfterVersion != input.GrantVersion {
			return identity.UnavailableError{}
		}
		return nil
	case identity.CommitOutcomeInProgress:
		return identity.InProgressError{CommandID: b.CommandID, RetryAfter: receipt.RetryAfter}
	case identity.CommitOutcomeNotCommitted:
		return identity.NotCommittedError{CommandID: b.CommandID}
	case identity.CommitOutcomeConflict:
		return identity.ConflictError{CommandID: b.CommandID}
	case identity.CommitOutcomeUnknown:
		return identity.UnknownCommitError{CommandID: b.CommandID}
	default:
		return identity.UnavailableError{}
	}
}

func (p *providerAccessTokenPhase) execute(ctx context.Context, coordinator *kernel.Coordinator) (receipt identity.CommandResult, err error) {
	b := p.input.binding()
	reservation, receipt, err := coordinator.ReserveCommand(ctx, b, p.command, p.plan)
	// An owned reservation and an in-flight replay both report InProgress.
	// Only the nonzero reservation authorizes this invocation to start Work.
	if err != nil || reservation == (kernel.Reservation{}) {
		return receipt, err
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	closed := false
	defer func() {
		if !closed {
			_, _ = coordinator.Abort(work, identity.UnavailableError{})
		}
	}()
	provisional, err := coordinator.ApplyFeature(ctx, work, p.command)
	if err != nil {
		closed = true
		return coordinator.Abort(work, err)
	}
	closed = true
	return coordinator.Commit(work, provisional)
}

func (p *providerAccessTokenPhase) currentDisclosureGrant(ctx context.Context) (rpPreparedTokenSet, error) {
	link, input := p.service.link, p.input
	_, caller, _, err := link.authenticateProviderAccessToken(ctx, p.request)
	if err != nil {
		return rpPreparedTokenSet{}, err
	}
	b := input.binding()
	if caller.Request.Tenant != authorization.TenantID(b.TenantID) || caller.Request.Subject.ID != authorization.SubjectID(b.UserID) {
		return rpPreparedTokenSet{}, identity.ForbiddenError{}
	}
	account, err := link.directory.GetOwnedProviderAccount(ctx, b.TenantID, b.UserID, input.Account.ID)
	if err != nil {
		return rpPreparedTokenSet{}, err
	}
	if account != input.account() {
		return rpPreparedTokenSet{}, identity.ForbiddenError{}
	}
	grant, err := link.providerRefreshGrant(ctx, b)
	if err != nil {
		clear(grant.Ciphertext)
		return rpPreparedTokenSet{}, err
	}
	now := link.config().Session.Validation.Clock.Now().UTC()
	if !input.matchesGrant(grant) || !rpUTCTime(now) || !now.Before(input.ExpiresAt) {
		clear(grant.Ciphertext)
		return rpPreparedTokenSet{}, identity.ForbiddenError{}
	}
	return grant, nil
}

// Only this post-commit path constructs portable access custody. Neither Work,
// request-key preparation nor a historical receipt can return a credential.
func (p *providerAccessTokenPhase) disclose(ctx context.Context) (out oauth.AccessTokenResult, err error) {
	defer func() {
		if err != nil {
			out.Destroy()
			out = oauth.AccessTokenResult{}
		}
	}()
	grant, err := p.currentDisclosureGrant(ctx)
	if err != nil {
		return out, err
	}
	defer clear(grant.Ciphertext)
	link := p.service.link
	err = link.useStoredProviderAccess(ctx, grant, p.input.Scopes, link.config().Session.Validation.Clock.Now().UTC(), func(ctx context.Context, access []byte) error {
		// Recheck after decryption, including fresh possession/policy and the
		// same primary account/vault generation. Never substitute a successor.
		current, err := p.currentDisclosureGrant(ctx)
		clear(current.Ciphertext)
		if err != nil {
			return err
		}
		scopes, err := oauth.NewScopeSet(p.input.Scopes)
		if err != nil {
			return identity.UnavailableError{}
		}
		out, err = oauth.NewAccessTokenResult(access, p.input.ExpiresAt, scopes, identity.CommitOutcomeCommitted, link.config().Session.Validation.Clock)
		return err
	})
	return out, err
}
