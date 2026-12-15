package reference

import (
	"context"
	"fmt"
	"maps"
	"net/netip"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type ssoProviderDeletionSessionState struct {
	owner   *ssoProviderDeletionState
	login   *ssopg.ProviderLoginService
	signing ssopg.ProviderDeletionSessionAcknowledgementConfig
}

// The original SP login owner supplies retained non-issuance custody. The
// deletion owner supplies the same tenant, organization, policy and contracts
// as browser admission; neither dependency is selected by an operator request.
func composeSSOProviderDeletionSession(signing *ssopg.ProviderDeletionSessionAcknowledgementConfig, owner *ssoProviderDeletionState, login *ssopg.ProviderLoginService) (*ssoProviderDeletionSessionState, error) {
	if signing == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_session"}
	if owner == nil || login == nil || nilServerDependency(owner.scope.Deletion.Authorization) || !validSSOProviderDeletionSessionSigning(*signing) {
		return nil, invalid
	}
	retained := *signing
	retained.Keys = maps.Clone(signing.Keys)
	return &ssoProviderDeletionSessionState{owner: owner, login: login, signing: retained}, nil
}

func validSSOProviderDeletionSessionSigning(signing ssopg.ProviderDeletionSessionAcknowledgementConfig) bool {
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if signing.CurrentKeyVersion == 0 || signing.Keys[signing.CurrentKeyVersion] == missing || len(signing.Keys) > 64 {
		return false
	}
	for version, key := range signing.Keys {
		if version == 0 || key == missing {
			return false
		}
	}
	return true
}

// SSOProviderDeletionSessionScope supplies the operator's current native bearer
// and the original admitted provider deletion generation. Tenant/organization
// policy, original login custody and signing keys remain graph-owned.
type SSOProviderDeletionSessionScope struct {
	Authentication organization.Authentication
	Network        netip.Addr
	ProviderID     sso.ProviderID
	CascadeID      organization.CascadeID
	Generation     uint64
}

func (SSOProviderDeletionSessionScope) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSessionScope(redacted)"))
}

func (SSOProviderDeletionSessionScope) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (SSOProviderDeletionSessionScope) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionSessionSettlementQuery selects one native batch of 1..64
// original sources. ExpectedRevision is the native concurrency precondition,
// not a caller-owned cursor. FailedRevocation and FailedCheckpoint preserve
// the native proved-noncommit recovery contracts and cannot be combined.
type SSOProviderDeletionSessionSettlementQuery struct {
	Source           ssopg.ProviderDeletionSessionSource
	Limit            uint16
	ExpectedRevision uint64
	FailedRevocation identity.CommandID
	FailedCheckpoint identity.CommandID
}

// SSOProviderDeletionSessionService exposes only the identity/session consumer
// continuation under the Reference graph's bounded lifetime. Native owners
// retain issuance, revocation, progress and signed receipt authority. It does
// not select cache invalidation, another consumer, a worker or an HTTP route.
type SSOProviderDeletionSessionService struct {
	state    *storeState
	selected *ssoProviderDeletionSessionState
}

func (*SSOProviderDeletionSessionService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSessionService(redacted)"))
}

func (*SSOProviderDeletionSessionService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (*SSOProviderDeletionSessionService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func newSSOProviderDeletionSessionService(state *storeState, selected *ssoProviderDeletionSessionState) (*SSOProviderDeletionSessionService, error) {
	if state == nil || selected == nil || selected.owner == nil {
		return nil, identity.UnavailableError{}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.features == nil || !state.features.composed || state.features.ssoProviderDeletion != selected.owner {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionSessionService{state: state, selected: selected}, nil
}

// Manifest observes only the original frozen source applicability. Selecting
// this port later cannot supply a missing legacy manifest or acknowledge work.
func (s *SSOProviderDeletionSessionService) Manifest(ctx context.Context, r SSOProviderDeletionSessionScope) (ssopg.ProviderDeletionSessionSourceManifest, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSessionSourceManifest{}, err
	}
	defer done()
	return owner.ObserveProviderDeletionSessionSourceManifest(bounded, r.ProviderID, r.CascadeID, r.Generation)
}

// Candidates returns a native bounded page of original issuance evidence.
// Exhaustion is not non-issuance proof, settlement or consumer completion.
func (s *SSOProviderDeletionSessionService) Candidates(ctx context.Context, r SSOProviderDeletionSessionScope, query ssopg.ProviderDeletionSessionCandidateQuery) (ssopg.ProviderDeletionSessionCandidatePage, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSessionCandidatePage{}, err
	}
	defer done()
	return owner.ListProviderDeletionSessionCandidates(bounded, r.ProviderID, r.CascadeID, r.Generation, query)
}

// ObserveNonIssuance reads native terminal proof for one original source.
// False without an error remains unproved. It neither retires custody nor
// acknowledges the consumer; SP always uses the graph's original login owner.
func (s *SSOProviderDeletionSessionService) ObserveNonIssuance(ctx context.Context, r SSOProviderDeletionSessionScope, source ssopg.ProviderDeletionSessionSource, sourceCommand identity.CommandID) (bool, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return false, err
	}
	defer done()
	query := ssopg.ProviderDeletionSessionNonIssuanceQuery{Source: source, SourceCommandID: sourceCommand}
	if source == ssopg.ProviderDeletionSessionSP {
		query.Login = s.selected.login
	}
	return owner.ObserveProviderDeletionSessionNonIssuance(bounded, r.ProviderID, r.CascadeID, r.Generation, query)
}

// Withdraw revokes one positively proven original issuance using the native
// session command owner. Repeating exact inputs recovers the original outcome;
// no target bearer or caller-selected user/session identity is accepted.
func (s *SSOProviderDeletionSessionService) Withdraw(ctx context.Context, r SSOProviderDeletionSessionScope, issuance identity.CommandID) (identity.CommandResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.ApplyProviderDeletionSession(bounded, r.ProviderID, r.CascadeID, r.Generation, issuance)
}

// RetryWithdrawal selects one native successor for an exact proved noncommit
// by the same operator. An unknown, pending or committed result is not retry
// authority. Exact native outcome and recovery details are returned unchanged.
func (s *SSOProviderDeletionSessionService) RetryWithdrawal(ctx context.Context, r SSOProviderDeletionSessionScope, issuance, failed identity.CommandID) (identity.CommandResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.RetryProviderDeletionSession(bounded, r.ProviderID, r.CascadeID, r.Generation, issuance, failed)
}

// Settle processes one native source prefix. It preserves current progress on
// a stale-revision conflict and native unresolved/recovery results. Only the
// native owner advances the cursor; exhaustion does not acknowledge deletion.
func (s *SSOProviderDeletionSessionService) Settle(ctx context.Context, r SSOProviderDeletionSessionScope, query SSOProviderDeletionSessionSettlementQuery) (ssopg.ProviderDeletionSessionSettlementResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSessionSettlementResult{}, err
	}
	defer done()
	return owner.SettleProviderDeletionSessionBatch(bounded, r.ProviderID, r.CascadeID, r.Generation, s.selected.settlementQuery(query))
}

func (s *ssoProviderDeletionSessionState) settlementQuery(query SSOProviderDeletionSessionSettlementQuery) ssopg.ProviderDeletionSessionSettlementQuery {
	native := ssopg.ProviderDeletionSessionSettlementQuery{
		Source: query.Source, Limit: query.Limit, ExpectedRevision: query.ExpectedRevision,
		FailedRevocation: query.FailedRevocation, FailedCheckpoint: query.FailedCheckpoint,
	}
	if query.Source == ssopg.ProviderDeletionSessionSP {
		native.Login = s.login
	}
	return native
}

// Acknowledge records the native session owner's signed proof only after every
// required original source is settled. Failed is an exact proved noncommit,
// not an arbitrary retry key. It neither applies the receipt nor closes cache
// or other consumers, and accepts no caller-supplied completion evidence.
func (s *SSOProviderDeletionSessionService) Acknowledge(ctx context.Context, r SSOProviderDeletionSessionScope, failed identity.CommandID) (ssopg.ProviderDeletionSessionAcknowledgementResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSessionAcknowledgementResult{}, err
	}
	defer done()
	return owner.AcknowledgeProviderDeletionSession(bounded, r.ProviderID, r.CascadeID, r.Generation, failed)
}

// Apply verifies the already retained native signed receipt and applies only
// identity/session. It accepts no receipt from the caller. Failed is reserved
// for native proved-noncommit recovery by the same operator.
func (s *SSOProviderDeletionSessionService) Apply(ctx context.Context, r SSOProviderDeletionSessionScope, failed identity.CommandID) (ssopg.ProviderDeletionSessionConsumerApplicationResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSessionConsumerApplicationResult{}, err
	}
	defer done()
	return owner.ApplyProviderDeletionSessionAcknowledgement(bounded, r.ProviderID, r.CascadeID, r.Generation, failed)
}

func (s *SSOProviderDeletionSessionService) enter(ctx context.Context, r SSOProviderDeletionSessionScope) (context.Context, *ssopg.ProviderService, func(), error) {
	if s == nil || s.state == nil || s.selected == nil || s.selected.owner == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	selected := s.selected
	if s.state.features.ssoProviderDeletion != selected.owner || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	if provider := selected.owner.scope.SessionProviderID; provider != "" && r.ProviderID != provider {
		done()
		return nil, nil, nil, sso.ErrForbidden
	}
	owner, err := selected.owner.nativeDeletionOperator(r.Authentication, r.Network, selected.owner.scope.Deletion.Authorization)
	if err == nil {
		owner, err = owner.WithProviderDeletionSessionSourceManifest()
	}
	if err == nil {
		owner, err = owner.WithProviderDeletionSessionSettlement()
	}
	if err == nil {
		owner, err = owner.WithProviderDeletionSessionAcknowledgement(selected.signing)
	}
	if err == nil {
		owner, err = owner.WithProviderDeletionSessionConsumerApplication()
	}
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return bounded, owner, done, nil
}
