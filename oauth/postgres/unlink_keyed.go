package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// KeyedUnlinkRequest selects one self-user browser unlink. The transport loads
// Primary from the committed password owner and supplies current cookie, CSRF
// and policy context. Those inputs are checked independently by this owner;
// possession of signed proof metadata alone never authorizes a mutation.
// ExpectedVersion is the account version, not a user or credential version.
// The key binds the original account/version/proof/configuration, not a retry's
// browser credentials. No remote provider revocation is performed.
type KeyedUnlinkRequest struct {
	TenantID        identity.TenantID
	UserID          identity.UserID
	AccountID       identity.AccountID
	ExpectedVersion uint64
	IdempotencyKey  identity.IdempotencyKey
	Session         bearerauth.BearerCredential
	CSRF            session.CSRFToken
	Primary         auth.ReauthenticationProof
	ActorScope      authorization.DecisionContext
	Network         string
}

func (KeyedUnlinkRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.KeyedUnlinkRequest(redacted)"))
}

func (KeyedUnlinkRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_unlink_request"}
}

func (r KeyedUnlinkRequest) MarshalText() ([]byte, error) { return r.MarshalJSON() }

func (r KeyedUnlinkRequest) validateScope(policy uint64) error {
	invalid := identity.InvalidInputError{Field: "oauth_unlink_request"}
	if _, err := identity.ParseIdentifierID(string(r.TenantID)); err != nil {
		return invalid
	}
	if _, err := identity.ParseIdentifierID(string(r.UserID)); err != nil {
		return invalid
	}
	if _, err := identity.ParseAccountID(string(r.AccountID)); err != nil || r.ExpectedVersion == 0 || r.ExpectedVersion == ^uint64(0) {
		return invalid
	}
	addr, err := netip.ParseAddr(r.Network)
	if err != nil || addr.Zone() != "" || addr.Unmap().String() != r.Network {
		return invalid
	}
	c := r.ActorScope
	if c.Validate() != nil || c.PolicyRevision != authorization.Revision(policy) || c.Request.Tenant != authorization.TenantID(r.TenantID) ||
		c.Request.Subject.Kind != authorization.SubjectUser || c.Request.Subject.ID != authorization.SubjectID(r.UserID) ||
		c.Request.Action != accountUnlinkOperation || c.Request.Resource.Type != "identity.user" || c.Request.Resource.ID != authorization.ResourceID(r.UserID) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *UnlinkService) authenticateKeyedUnlink(ctx context.Context, r KeyedUnlinkRequest) (session.Session, error) {
	link, c := s.link, s.link.config()
	if err := r.validateScope(s.config.Query.PolicyVersion); err != nil {
		return session.Session{}, err
	}
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return session.Session{}, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return session.Session{}, identity.ForbiddenError{}
	}
	observed, err := link.sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential})
	if err != nil || !observed.Authenticated || observed.ValidateAt(c.Session.Validation.Clock.Now()) != nil {
		return session.Session{}, identity.ForbiddenError{}
	}
	b, err := observed.Session.Bindings()
	if err != nil || b.TenantID != r.TenantID || b.UserID != r.UserID || !link.possesses(r.TenantID, r.Session, r.CSRF, observed.Session) {
		return session.Session{}, identity.ForbiddenError{}
	}
	lifetime, err := observed.Session.LifetimeAcross(c.Session.Validation.Clock.Now())
	if err != nil || !lifetime.Fresh {
		return session.Session{}, identity.ForbiddenError{}
	}
	caller := r.ActorScope.Clone()
	caller.Request.Environment.Time = c.Session.Validation.Clock.Now().UTC()
	decision, err := c.Coordinator.AdmissionPolicy.Authorization.Decide(ctx, caller)
	if err != nil || decision.Outcome != authorization.Allow || decision.Revision != caller.PolicyRevision {
		return session.Session{}, identity.ForbiddenError{}
	}
	return observed.Session, nil
}

// UnlinkKeyed authenticates the current cookie and synchronizer before looking
// up any key. Only the original proof's same browser session/version may create
// or resume preparation. A fresh same-user successor can read an existing exact
// key and recover its outcome, never execute unfinished work or renew expiry.
// Dependencies are borrowed; calls are bounded and may overlap independently.
func (s *UnlinkService) UnlinkKeyed(ctx context.Context, r KeyedUnlinkRequest) (out identity.AccountUnlinkResult, err error) {
	return s.unlinkKeyed(ctx, r, false)
}

// UnlinkKeyedAndRevoke selects deferred provider revocation without changing
// the local-only keyed entry point. The choice is bound to the exact key, and
// a fresh successor session still can only recover the original local outcome.
func (s *UnlinkService) UnlinkKeyedAndRevoke(ctx context.Context, r KeyedUnlinkRequest) (identity.AccountUnlinkResult, error) {
	return s.unlinkKeyed(ctx, r, true)
}

func (s *UnlinkService) unlinkKeyed(ctx context.Context, r KeyedUnlinkRequest, revokeProvider bool) (out identity.AccountUnlinkResult, err error) {
	if ctx == nil || s == nil || s.link == nil || s.link.config == nil || s.link.sessions == nil {
		return out, identity.InvalidInputError{Field: "oauth_unlink_request"}
	}
	if revokeProvider && s.revocation == nil {
		return out, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Query.MaximumDuration)
	defer cancel()
	current, err := s.authenticateKeyedUnlink(ctx, r)
	if err != nil {
		return out, err
	}
	intent, err := s.keyedUnlinkIntent(r, revokeProvider)
	if err != nil {
		return out, err
	}
	currentBinding, err := current.Bindings()
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	originalSession := currentBinding.SessionID == r.Primary.SessionID && currentBinding.Version == r.Primary.SessionVersion
	phase := &rpUnlinkPhase{service: s.link, keyed: &keyedUnlinkPhase{service: s, request: r, revokeProvider: revokeProvider}}
	uow, _, err := s.coordinator(phase)
	if err != nil {
		return out, err
	}
	caller := r.ActorScope.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: accountUnlinkOperation}
	var key kernel.RequestKeyPreparationBinding
	var wire []byte
	if originalSession {
		key, wire, err = uow.ResolveAccountUnlinkKey(ctx, r.IdempotencyKey, intent, caller)
	} else {
		var found bool
		key, wire, found, err = uow.ReadAccountUnlinkKey(ctx, r.IdempotencyKey, intent, caller)
		if err == nil && !found {
			err = identity.ForbiddenError{}
		}
	}
	defer clear(wire)
	if err != nil {
		if phase.keyed.rejection != nil {
			return out, phase.keyed.rejection
		}
		return out, err
	}
	input, err := phase.keyed.open(ctx, key, wire)
	if err != nil {
		return out, err
	}
	recovery := identity.AccountUnlinkRecoveryRequest{CommandID: key.Admission.CommandID, TenantID: r.TenantID, UserID: r.UserID, AccountID: r.AccountID, ActorScope: r.ActorScope}
	out, err = s.Recover(ctx, recovery)
	if !originalSession || out.CommitOutcome == identity.CommitOutcomeCommitted || out.CommitOutcome == identity.CommitOutcomeNotCommitted || out.CommitOutcome == identity.CommitOutcomeConflict {
		return out, err
	}
	var unknown identity.UnknownCommitError
	if err != nil && !errors.As(err, &unknown) {
		return out, err
	}
	if !s.config.Query.Clock.Now().UTC().Before(input.Deadline) {
		return out, identity.UnknownCommitError{CommandID: key.Admission.CommandID}
	}
	csrf, err := s.keyedUnlinkCSRF(r)
	if err != nil || csrf != input.CSRFCommitment {
		return out, identity.ConflictError{}
	}
	return s.unlink(ctx, UnlinkRequest{CommandID: key.Admission.CommandID, Change: input.Change, Session: r.Session, CSRF: r.CSRF,
		Primary: r.Primary, ActorScope: r.ActorScope, FactorAuthorityVersion: input.FactorVersion, Network: input.Network}, input.CounterKeys, revokeProvider)
}

// The retained deadline is the original password owner's bound, never a new
// lease minted by a key lookup or a successor's current authentication.
type keyedUnlinkPhase struct {
	service        *UnlinkService
	request        KeyedUnlinkRequest
	revokeProvider bool
	rejection      error
}
