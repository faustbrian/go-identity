package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// AdminPasswordSetActorSource selects the genuine completed password/TOTP cookie
// reader. It reuses that reader's key/profile configuration, not MFA-reset
// authorization or authority. Dependencies and pool remain borrowed.
type AdminPasswordSetActorSource struct{ source *AdminMFAResetActorSource }

func (AdminPasswordSetActorSource) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.AdminPasswordSetActorSource(redacted)"))
}
func (AdminPasswordSetActorSource) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminPasswordSetActorSource) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewAdminPasswordSetActorSource freezes the existing completed-password/MFA
// reader and retained synchronizer key without IO. It supplies no permission.
func NewAdminPasswordSetActorSource(pool *database.Pool, config SessionServiceConfig, csrf session.CSRFKey) (*AdminPasswordSetActorSource, error) {
	source, err := NewAdminMFAResetActorSource(pool, config, csrf)
	if err != nil {
		return nil, err
	}
	return &AdminPasswordSetActorSource{source: source}, nil
}

// AdminPasswordSetActor is private original possession custody. It cannot be
// constructed from a caller-owned GetResult or renewed after its cutoff.
type AdminPasswordSetActor struct{ state *adminPasswordSetActorState }
type adminPasswordSetActorState struct {
	source   *AdminPasswordSetActorSource
	observed session.GetResult
	target   identity.UserID
	csrf     session.CSRFToken
	until    time.Time
}

// Prepare authenticates original cookie and synchronizer possession for a
// different target. It issues no proof/session and makes no policy decision.
// Original validity, primary and TOTP cutoffs remain exclusive and unchanged.
func (s *AdminPasswordSetActorSource) Prepare(ctx context.Context, request session.GetRequest, csrf session.CSRFToken, target identity.UserID) (AdminPasswordSetActor, error) {
	if ctx == nil || s == nil || s.source == nil || request.Credential.Kind() != session.CredentialCookie || target == "" {
		return AdminPasswordSetActor{}, identity.ForbiddenError{}
	}
	observed, err := s.source.sessions.Get(ctx, request)
	if err != nil {
		return AdminPasswordSetActor{}, err
	}
	now := s.source.clock.Now()
	if requireFreshAdminMFAResetActor(observed, now) != nil {
		return AdminPasswordSetActor{}, identity.ForbiddenError{}
	}
	spec, err := observed.Session.Bindings()
	if err != nil || spec.UserID == target || spec.TenantID != request.TenantID || !now.Before(spec.Authentication.Proof.IssuedAt.Add(15*time.Minute)) {
		return AdminPasswordSetActor{}, identity.ForbiddenError{}
	}
	if observed.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, csrf, s.source.csrf) != nil {
		return AdminPasswordSetActor{}, identity.ForbiddenError{}
	}
	factor, _ := observed.Session.MFAAuthentication().Bindings()
	until := earliestAdminRevokeDeadline(observed.ValidUntil(), spec.Authentication.Proof.IssuedAt.Add(15*time.Minute), factor.VerifiedAt.Add(15*time.Minute))
	return AdminPasswordSetActor{state: &adminPasswordSetActorState{source: s, observed: observed, target: target, csrf: csrf, until: until}}, nil
}

// Original returns unchanged native observation custody, not renewed authority.
func (a AdminPasswordSetActor) Original() (session.GetResult, error) {
	if a.state == nil {
		return session.GetResult{}, identity.ForbiddenError{}
	}
	return a.state.observed, nil
}

// ValidUntil returns the original exclusive cutoff; zero actor returns zero.
func (a AdminPasswordSetActor) ValidUntil() time.Time {
	if a.state == nil {
		return time.Time{}
	}
	return a.state.until
}

// CheckOriginalAt checks retained original time bounds without IO or renewal.
func (a AdminPasswordSetActor) CheckOriginalAt(now time.Time) error {
	if a.state == nil || !now.Before(a.state.until) {
		return identity.ForbiddenError{}
	}
	return requireFreshAdminMFAResetActor(a.state.observed, now)
}

// RequireCurrent fences actor directory/credential/authorization, original TOTP
// and session synchronizer in the target command's sole Work. It does not decide
// permission; the native password owner must separately authorize exact target.
func (a AdminPasswordSetActor) RequireCurrent(ctx context.Context, w kernel.Work, owner kernel.AdminPasswordSetContributor, command identity.Command) error {
	if ctx == nil || a.state == nil || owner == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registration, _, err := w.FeatureScope(owner)
	p := a.state
	spec, specErr := p.observed.Session.Bindings()
	if err != nil || specErr != nil || registration.Operation != identity.AdminPasswordSetOperation() || b.UserID != p.target || b.TenantID != spec.TenantID || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(spec.UserID) {
		return identity.ForbiddenError{}
	}
	actorBinding := b
	actorBinding.UserID = spec.UserID
	source := p.source.source
	directory, credential, policy, err := OriginalMFAPasswordSessionAdmission(source.profile, p.observed.Session, actorBinding)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, owner, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, owner, policy); err != nil {
		return err
	}
	factor, err := p.observed.Session.MFAAuthentication().Bindings()
	if err != nil {
		return err
	}
	if err := mfapg.RequireAdminPasswordSetActorTOTP(ctx, w, owner, command, spec.UserID, factor.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := RequireCSRF(ctx, w, source.repository, p.observed.Session, p.csrf, source.csrf); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return a.CheckOriginalAt(now)
}

func (AdminPasswordSetActor) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.AdminPasswordSetActor(redacted)"))
}
func (AdminPasswordSetActor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminPasswordSetActor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
