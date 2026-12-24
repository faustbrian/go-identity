package passwordpostgres

import (
	"context"
	"fmt"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// DeletionPrimaryConfig selects native single-factor password-cookie deletion.
// MaximumAge is positive and at most five minutes. Session lifetime and stored
// freshness can only shorten it. Configure identity.deletion.request as an
// explicit native reauthentication target; no other proof action is accepted.
type DeletionPrimaryConfig struct {
	Audience   string
	MaximumAge time.Duration
	CSRFKeys   []session.CSRFKey
}

// DeletionPrimaryRequest carries original cookie and stored synchronizer
// custody. Proof is required only for Request; Confirm requires it to be zero.
// Caller is trusted authenticated transport context, never an HTTP body.
type DeletionPrimaryRequest struct {
	Session   bearer.BearerCredential
	Proof     auth.ReauthenticationProof
	Caller    authorization.DecisionContext
	CSRFToken session.CSRFToken
}

// DeletionPrimarySource borrows the existing native password and session owners.
// It adds no verifier, signer, transaction or replay store. Zero is invalid.
type DeletionPrimarySource struct{ primary *EmailPrimarySource }

type deletionPrimaryAdmission struct {
	source   *DeletionPrimarySource
	intent   identity.DeletionRequestCommandSpec
	original session.Session
	request  DeletionPrimaryRequest
	password EmailPrimaryAdmission
	csrf     session.CSRFKey
	deadline time.Time
	consume  bool
}

func (DeletionPrimaryRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.DeletionPrimaryRequest(redacted)"))
}
func (DeletionPrimaryRequest) MarshalJSON() ([]byte, error) { return nil, password.ErrPasswordWork }
func (DeletionPrimaryRequest) MarshalText() ([]byte, error) { return nil, password.ErrPasswordWork }
func (*DeletionPrimarySource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.DeletionPrimarySource(redacted)"))
}
func (*deletionPrimaryAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.DeletionPrimaryAdmission(redacted)"))
}

// NewDeletionPrimarySource validates an explicit native allowlist and CSRF
// configuration without I/O. It enables no HTTP route or generic proof action.
func NewDeletionPrimarySource(source *ReauthenticationService, c DeletionPrimaryConfig) (*DeletionPrimarySource, error) {
	if c.MaximumAge <= 0 || c.MaximumAge > 5*time.Minute {
		return nil, password.ErrPasswordWork
	}
	primary, err := newSelectedPrimarySource(source, nil, EmailPrimaryConfig{Action: identity.DeletionRequestOperation, Audience: c.Audience,
		MaximumAge: c.MaximumAge, Transport: session.CredentialCookie, CSRFKeys: c.CSRFKeys}, false, 5*time.Minute)
	if err != nil {
		return nil, err
	}
	return &DeletionPrimarySource{primary: primary}, nil
}

// PreparePassword verifies the original signed native password proof, its
// committed record, exact fresh session and stored CSRF before returning opaque
// custody. Consumption and current authority checks remain in the same Work as
// original confirmation issuance. No proof or time is refreshed here.
func (s *DeletionPrimarySource) PreparePassword(ctx context.Context, intent identity.DeletionRequestCommandSpec, r DeletionPrimaryRequest) (kernel.DeletionPrimaryAdmission, error) {
	if s == nil || s.primary == nil || ctx == nil || !validDeletionCaller(intent, r.Caller, identity.DeletionRequestOperation) {
		return nil, identity.ForbiddenError{}
	}
	if _, err := identity.NewDeletionRequestCommand(intent); err != nil {
		return nil, err
	}
	prepared, err := s.primary.prepare(ctx, EmailPrimaryRequest{TenantID: intent.Binding.TenantID, CommandID: intent.Binding.CommandID,
		Session: r.Session, Proof: r.Proof, Caller: r.Caller, CSRFToken: r.CSRFToken}, intent.Binding.UserID)
	if err != nil {
		return nil, err
	}
	state := prepared.custody()
	if err := matchDeletionSession(intent, state.original); err != nil {
		return nil, err
	}
	deadline, err := prepared.Deadline()
	if err != nil {
		return nil, err
	}
	fresh, err := s.sessionDeadline(state.original)
	if err != nil {
		return nil, err
	}
	if fresh.Before(deadline) {
		deadline = fresh
	}
	if !s.primary.source.c.Verifier.Now().Before(deadline) {
		return nil, identity.ForbiddenError{}
	}
	return &deletionPrimaryAdmission{source: s, intent: intent, original: state.original, request: r, password: prepared, csrf: state.csrfKey, deadline: deadline, consume: true}, nil
}

// PrepareSession authenticates the same original native cookie and synchronizer
// for confirmation, without reusing the already consumed password proof. The
// capability owner independently authenticates the exact confirmation token.
func (s *DeletionPrimarySource) PrepareSession(ctx context.Context, intent identity.DeletionRequestCommandSpec, r DeletionPrimaryRequest) (kernel.DeletionPrimaryAdmission, error) {
	if s == nil || s.primary == nil || ctx == nil || r.Proof != (auth.ReauthenticationProof{}) || !validDeletionCaller(intent, r.Caller, identity.DeletionConfirmOperation) || r.CSRFToken == (session.CSRFToken{}) {
		return nil, identity.ForbiddenError{}
	}
	if _, err := identity.NewDeletionRequestCommand(intent); err != nil {
		return nil, err
	}
	source := s.primary.source
	bounded, cancel := context.WithTimeout(ctx, source.c.Repository.MaximumDuration)
	defer cancel()
	original, err := source.lookup(bounded, intent.Binding.TenantID, r.Session)
	if err != nil {
		return nil, err
	}
	if err := matchDeletionSession(intent, original); err != nil {
		return nil, err
	}
	csrf, err := original.CSRFState().Bindings()
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	var key session.CSRFKey
	for _, candidate := range s.primary.config.CSRFKeys {
		if candidate.Version() == csrf.KeyVersion {
			key = candidate
			break
		}
	}
	if key.Version() == 0 || original.CSRFState().Check(session.CSRFBinding{TenantID: intent.Binding.TenantID, SessionID: intent.SessionID, SessionVersion: intent.SessionVersion}, r.CSRFToken, key) != nil {
		return nil, identity.ForbiddenError{}
	}
	binding := intent.Binding
	binding.OperationID = identity.DeletionConfirmOperation
	binding.SchemaID = identity.DeletionConfirmSchema
	if err := source.authorize(bounded, r.Caller, binding, ReauthenticationTarget{Purpose: "identity.password.verify", Action: identity.DeletionConfirmOperation, Audience: s.primary.config.Audience}); err != nil {
		return nil, err
	}
	deadline, err := s.sessionDeadline(original)
	if err != nil || !source.c.Verifier.Now().Before(deadline) {
		return nil, identity.ForbiddenError{}
	}
	return &deletionPrimaryAdmission{source: s, intent: intent, original: original, request: r, csrf: key, deadline: deadline}, nil
}

func matchDeletionSession(intent identity.DeletionRequestCommandSpec, original session.Session) error {
	b, err := original.Bindings()
	if err != nil || b.TenantID != intent.Binding.TenantID || b.UserID != intent.Binding.UserID || b.SessionID != intent.SessionID || b.Version != intent.SessionVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func validDeletionCaller(intent identity.DeletionRequestCommandSpec, c authorization.DecisionContext, action string) bool {
	return validEmailPrimaryCaller(c) && c.PolicyRevision == authorization.Revision(intent.Binding.PolicyVersion) && c.Request.Tenant == authorization.TenantID(intent.Binding.TenantID) &&
		c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == authorization.SubjectID(intent.Binding.UserID) && c.Request.Action == authorization.Action(action) &&
		c.Request.Resource.Type == "identity.user" && c.Request.Resource.ID == authorization.ResourceID(intent.Binding.UserID)
}

func (s *DeletionPrimarySource) sessionDeadline(original session.Session) (time.Time, error) {
	b, err := original.Bindings()
	if err != nil {
		return time.Time{}, err
	}
	now := s.primary.source.c.Verifier.Now()
	lifetime, err := original.LifetimeAcross(now)
	if err != nil || !lifetime.Fresh || b.Authentication.Kind != session.AuthenticationVerified || original.MFAAuthentication() != (session.MFAAuthentication{}) {
		return time.Time{}, identity.ForbiddenError{}
	}
	deadline := b.Authentication.Proof.IssuedAt.Add(s.primary.config.MaximumAge)
	if lifetime.ExpiresAt.Before(deadline) {
		deadline = lifetime.ExpiresAt
	}
	return deadline, nil
}

func (a *deletionPrimaryAdmission) Deadline() (time.Time, error) {
	if a == nil || a.source == nil || a.deadline.IsZero() {
		return time.Time{}, identity.ForbiddenError{}
	}
	return a.deadline, nil
}

func (a *deletionPrimaryAdmission) CheckDeletion(ctx context.Context, w kernel.DeletionAdmissionWork) error {
	if a == nil || a.source == nil || ctx == nil {
		return identity.ForbiddenError{}
	}
	intent, consume, err := w.Intent()
	if err != nil || intent != a.intent || consume && !a.consume {
		return identity.ForbiddenError{}
	}
	primary := a.source.primary
	directory, credential, policy, err := primary.originalAdmission(a.original, intent.Binding)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireOriginal(ctx, directory, credential, policy); err != nil {
		return err
	}
	if err := sessionpg.RequireCSRF(ctx, w, primary.source.c.Session, a.original, a.request.CSRFToken, a.csrf); err != nil {
		return err
	}
	if err := requireUnlinkPasswordMaterial(ctx, w, credential.Credential, primary.source.repository.limits); err != nil {
		return err
	}
	check := func(ctx context.Context) error {
		now, err := w.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		if !now.Before(a.deadline) {
			return identity.ForbiddenError{}
		}
		return nil
	}
	if err := check(ctx); err != nil {
		return err
	}
	if consume {
		if a.password.custody == nil {
			return identity.ForbiddenError{}
		}
		if err := consumeBoundReauthenticationRecord(ctx, w, intent.Binding, a.password.custody().record, check); err != nil {
			return err
		}
	}
	return check(ctx)
}
