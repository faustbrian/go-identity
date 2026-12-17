package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// AdminMFARecoveryIssueService borrows its explicitly selected graph lifetime.
// Capture authenticates the independent approver; Issue authenticates the
// administrator. Neither accepts caller-constructed actor or reset authority.
type AdminMFARecoveryIssueService struct{ state *storeState }

// AdminMFARecoveryIssue returns a private direct-Go handle, never an HTTP route.
func (f FeatureSet) AdminMFARecoveryIssue() (*AdminMFARecoveryIssueService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.adminMFARecoveryIssue == nil {
		return nil, identity.UnavailableError{}
	}
	return &AdminMFARecoveryIssueService{state: f.state}, nil
}

// Capture delegates the independently authenticated non-target approver's own
// native cookie and CSRF. Its opaque purpose-bound locator is not present
// approval or permission to issue. Reset approvals cannot substitute.
func (s *AdminMFARecoveryIssueService) Capture(ctx context.Context, request session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFARecoveryIssueIntent) (mfa.AdminMFARecoveryIssueApprovalReference, error) {
	if s == nil || s.state == nil {
		return mfa.AdminMFARecoveryIssueApprovalReference{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return mfa.AdminMFARecoveryIssueApprovalReference{}, err
	}
	defer done()
	owner := s.state.features.adminMFARecoveryIssue
	if owner == nil || owner.capture == nil {
		return mfa.AdminMFARecoveryIssueApprovalReference{}, identity.UnavailableError{}
	}
	return owner.capture.Capture(work, request, csrf, key, intent)
}

// Issue delegates the actual administrator's fresh native cookie/CSRF, exact
// intent and independent approval locator. Network is trusted transport
// attribution, never an administrative request-body selector. A committed
// CommandResult proves durable issuance/queuing only, not dispatch, receipt,
// redemption, an authenticated session or completed reset cascade consumers.
// No capability secret, recipient address or rendered message is returned.
func (s *AdminMFARecoveryIssueService) Issue(ctx context.Context, request session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, network string) (identity.CommandResult, error) {
	if s == nil || s.state == nil {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	owner := s.state.features.adminMFARecoveryIssue
	if owner == nil || owner.issuer == nil {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	return owner.issuer.Issue(work, request, csrf, key, intent, approval, network)
}
