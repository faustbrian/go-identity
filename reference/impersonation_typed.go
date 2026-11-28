package reference

import (
	"context"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
)

type impersonationPrivateResults struct {
	deny   *impersonationpg.PrivateDenyResultService
	revoke *impersonationpg.PrivateRevokeResultService
	start  *impersonationpg.PrivateStartResultService
	stop   *impersonationpg.PrivateStopResultService
}

// ListGrants returns one authorized, durably audited Go-only inventory page.
// Missing configuration, unavailable primary authority or audit failure returns
// no entries or continuation. Listed child status is not permission to use it.
func (s *ImpersonationService) ListGrants(ctx context.Context, input impersonationpg.GrantInventoryInput) (impersonation.GrantInventoryPage, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.GrantInventoryPage{}, err
	}
	defer done()
	if owner.inventory == nil {
		return impersonation.GrantInventoryPage{}, identity.UnavailableError{}
	}
	return owner.inventory.ListGrants(w, input)
}

func (s *impersonationState) configurePrivateResults(policy authorization.Service) error {
	var result impersonationPrivateResults
	var err error
	if s.denial && !s.direct {
		result.deny, err = impersonationpg.NewPrivateDenyResultService(s.native, policy)
		if err != nil {
			return err
		}
	}
	result.revoke, err = impersonationpg.NewPrivateRevokeResultService(s.native, policy)
	if err != nil {
		return err
	}
	result.start, err = impersonationpg.NewPrivateStartResultService(s.native, policy)
	if err != nil {
		return err
	}
	result.stop, err = impersonationpg.NewPrivateStopResultService(s.native, policy)
	if err != nil {
		return err
	}
	s.private = result
	return nil
}

// RequestGrant submits a pending grant using the selected keyed request owner.
// The typed result is the original committed state, not the grant's latest state.
func (s *ImpersonationService) RequestGrant(ctx context.Context, input impersonationpg.KeyedRequestInput) (impersonation.RequestResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.RequestResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.keyedRequest == nil {
		return impersonation.RequestResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.keyedRequest.RequestGrant(w, input)
}

// RecoverRequestGrant reads the original pending state with current authorization.
func (s *ImpersonationService) RecoverRequestGrant(ctx context.Context, auth impersonationpg.Authentication, binding identity.CommandBinding) (impersonation.RequestResult, identity.CommandResult, error) {
	w, done, native, err := s.enter(ctx)
	if err != nil {
		return impersonation.RequestResult{}, identity.CommandResult{}, err
	}
	defer done()
	return native.RecoverRequestGrant(w, auth, binding)
}

// ApproveQuorum records an independent decision and returns the original
// version and quorum after that decision. It never starts impersonation.
func (s *ImpersonationService) ApproveQuorum(ctx context.Context, input impersonationpg.KeyedApprovalInput) (impersonation.ApproveResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.ApproveResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.keyedApproval == nil {
		return impersonation.ApproveResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.keyedApproval.ApproveQuorum(w, input)
}

// RecoverApproveQuorum reads the original post-decision quorum with current authorization.
func (s *ImpersonationService) RecoverApproveQuorum(ctx context.Context, auth impersonationpg.Authentication, binding identity.CommandBinding) (impersonation.ApproveResult, identity.CommandResult, error) {
	w, done, native, err := s.enter(ctx)
	if err != nil {
		return impersonation.ApproveResult{}, identity.CommandResult{}, err
	}
	defer done()
	return native.RecoverApproveQuorum(w, auth, binding)
}

// CurrentQuorum reads safe metadata and its exact version from one authorized
// primary snapshot. It requires the native Denial or direct-start profile.
func (s *ImpersonationService) CurrentQuorum(ctx context.Context, input impersonationpg.QuorumInput) (impersonation.QuorumResult, error) {
	w, done, native, err := s.enter(ctx)
	if err != nil {
		return impersonation.QuorumResult{}, err
	}
	defer done()
	return native.CurrentQuorum(w, input)
}

// ExecuteDeny commits the prepared denial and returns the original denied
// Grant only with separate disclosure authorization. An error can accompany
// a committed receipt when disclosure fails. Use Execute for receipt only.
func (s *ImpersonationService) ExecuteDeny(ctx context.Context, input impersonationpg.PreparedCommand) (impersonation.DenyResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.DenyResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.private.deny == nil {
		return impersonation.DenyResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.private.deny.Execute(w, input)
}

// RecoverDeny reads the privately authorized original denial without repeating it.
func (s *ImpersonationService) RecoverDeny(ctx context.Context, auth impersonationpg.Authentication, binding identity.CommandBinding) (impersonation.DenyResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.DenyResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.private.deny == nil {
		return impersonation.DenyResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.private.deny.Recover(w, auth, binding)
}

// ExecuteRevoke commits the prepared revocation and returns the original
// revoked Grant only with separate disclosure authorization. An error can
// accompany a committed receipt when disclosure fails. Use Execute for receipt only.
func (s *ImpersonationService) ExecuteRevoke(ctx context.Context, input impersonationpg.PreparedCommand) (impersonation.RevokeResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.RevokeResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.private.revoke == nil {
		return impersonation.RevokeResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.private.revoke.Execute(w, input)
}

// RecoverRevoke reads the privately authorized original revocation without repeating it.
func (s *ImpersonationService) RecoverRevoke(ctx context.Context, auth impersonationpg.Authentication, binding identity.CommandBinding) (impersonation.RevokeResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.RevokeResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.private.revoke == nil {
		return impersonation.RevokeResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.private.revoke.Recover(w, auth, binding)
}

// Start activates the exact approved grant. Only the original acknowledged
// request can reveal the child credential and synchronizer.
func (s *ImpersonationService) Start(ctx context.Context, input impersonationpg.KeyedStartInput) (impersonationpg.StoppableActivationResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonationpg.StoppableActivationResult{}, err
	}
	defer done()
	if owner.keyed == nil {
		return impersonationpg.StoppableActivationResult{}, identity.UnavailableError{}
	}
	return owner.keyed.Start(w, input)
}

// StartWithoutApproval activates a child only under the explicit direct-start
// profile. Retries recover metadata and cannot reveal another credential.
func (s *ImpersonationService) StartWithoutApproval(ctx context.Context, input impersonationpg.KeyedDirectStartInput) (impersonationpg.StoppableActivationResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonationpg.StoppableActivationResult{}, err
	}
	defer done()
	if owner.keyed == nil {
		return impersonationpg.StoppableActivationResult{}, identity.UnavailableError{}
	}
	return owner.keyed.StartWithoutApproval(w, input)
}

// RecoverStart reads separately authorized original activation metadata. It
// neither returns nor consumes any reveal-once child material.
func (s *ImpersonationService) RecoverStart(ctx context.Context, auth impersonationpg.Authentication, binding identity.CommandBinding) (impersonation.StartResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.StartResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.private.start == nil {
		return impersonation.StartResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.private.start.Recover(w, auth, binding)
}

// PrepareStop checks the exact child credential and synchronizer without
// changing either the child or the ordinary session.
func (s *ImpersonationService) PrepareStop(ctx context.Context, input impersonationpg.StopInput) (impersonationpg.PreparedStop, error) {
	w, done, native, err := s.enter(ctx)
	if err != nil {
		return impersonationpg.PreparedStop{}, err
	}
	defer done()
	return native.PrepareStop(w, input)
}

// ExecuteStop stops only the child. The optional original bearer can establish
// the old parent's continued validity, never issue a replacement.
func (s *ImpersonationService) ExecuteStop(ctx context.Context, input impersonationpg.PreparedStop, originalParent authentication.BearerCredential) (impersonationpg.StopResult, error) {
	w, done, native, err := s.enter(ctx)
	if err != nil {
		return impersonationpg.StopResult{}, err
	}
	defer done()
	return native.ExecuteStop(w, input, originalParent)
}

// RecoverStop reconciles the exact Stop receipt using only the original child proof.
func (s *ImpersonationService) RecoverStop(ctx context.Context, child impersonationpg.StopAuthentication, binding identity.CommandBinding) (identity.CommandResult, error) {
	w, done, native, err := s.enter(ctx)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return native.RecoverStop(w, child, binding)
}

// ExecuteTypedStop also projects the privately authorized original stopped
// Grant. On disclosure failure the native result still reports the actual
// receipt and any checked old parent.
func (s *ImpersonationService) ExecuteTypedStop(ctx context.Context, input impersonationpg.PreparedStop, auth impersonationpg.Authentication) (impersonation.StopResult, impersonationpg.StopResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.StopResult{}, impersonationpg.StopResult{}, err
	}
	defer done()
	if owner.private.stop == nil {
		return impersonation.StopResult{}, impersonationpg.StopResult{}, identity.UnavailableError{}
	}
	return owner.private.stop.Execute(w, input, auth)
}

// RecoverTypedStop reconciles a Stop with child proof and separately authorized
// original-actor history. It does not resume or reissue any session.
func (s *ImpersonationService) RecoverTypedStop(ctx context.Context, child impersonationpg.StopAuthentication, auth impersonationpg.Authentication, binding identity.CommandBinding) (impersonation.StopResult, identity.CommandResult, error) {
	w, done, owner, err := s.enterOwner(ctx)
	if err != nil {
		return impersonation.StopResult{}, identity.CommandResult{}, err
	}
	defer done()
	if owner.private.stop == nil {
		return impersonation.StopResult{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.private.stop.Recover(w, child, auth, binding)
}
