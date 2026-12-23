package postgres

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

const adminMFAResetApprovalAction = "identity.mfa.admin-reset-approval"
const adminMFAResetAction = "identity.admin.mfa-reset"

// First native administrative-reset composition matches the existing ordinary
// password+TOTP administration profile's exclusive fifteen-minute TOTP cutoff.
// This is an explicit local supported profile, not a generic MFA restriction;
// OTP/recovery/trusted-device/passkey/organization sessions never fall back.
const adminMFAResetActorTOTPMaximumAge = 15 * time.Minute

// AdminMFAResetActorSource authenticates actual cookie possession against the
// owned primary password/MFA session reader. It issues no approval, command,
// token or session and makes no policy decision. Pool ownership stays external.
type AdminMFAResetActorSource struct {
	sessions   *session.SessionService
	profile    IdentifierAdmissionConfig
	repository Config
	clock      session.IssuerClock
	csrf       session.CSRFKey
}

// NewAdminMFAResetActorSource selects the existing password-primary MFA reader,
// not the ordinary NewSessionService branch which deliberately rejects MFA.
// The source's local admission then selects only completed password+TOTP.
// Construction performs no IO; histories/profile/keys must match native owners.
func NewAdminMFAResetActorSource(pool *database.Pool, config SessionServiceConfig, csrf session.CSRFKey) (*AdminMFAResetActorSource, error) {
	if csrf.Version() == 0 {
		return nil, session.ErrInvalidInput
	}
	sessions, err := NewMFAPasswordSessionService(pool, config)
	if err != nil {
		return nil, err
	}
	profile := config.Profile
	profile.GlobalAuthorityID = strings.Clone(profile.GlobalAuthorityID)
	profile.PolicyNamespace = strings.Clone(profile.PolicyNamespace)
	profile.Audience = strings.Clone(profile.Audience)
	profile.AuthenticationMethod = strings.Clone(profile.AuthenticationMethod)
	profile.CredentialOwner = strings.Clone(profile.CredentialOwner)
	return &AdminMFAResetActorSource{sessions: sessions, profile: profile, repository: config.Repository, clock: config.Validation.Clock, csrf: csrf}, nil
}

// AdminMFAResetActor retains original possession custody from this source, not
// a caller-constructed GetResult. Zero denies. Copies do not renew deadlines.
// It contains no reusable cookie/bearer credential. CSRF custody stays with this
// actor's native invocation and is never delegated between approver and resetter.
type AdminMFAResetActor struct{ state *adminMFAResetActorState }
type adminMFAResetActorState struct {
	source    *AdminMFAResetActorSource
	intent    mfa.AdminMFAResetIntent
	operation string
	observed  session.GetResult
	csrf      session.CSRFToken
	until     time.Time
}

// PrepareReset authenticates only the initiating administrator's own cookie.
// The independent approval reference and policy decision remain separate owners.
func (s *AdminMFAResetActorSource) PrepareReset(ctx context.Context, intent mfa.AdminMFAResetIntent, request session.GetRequest, csrf session.CSRFToken) (AdminMFAResetActor, error) {
	return s.prepare(ctx, intent, request, csrf, adminMFAResetAction)
}

// PrepareApproval authenticates only the distinct non-target approver's own
// cookie for native approval capture. This internal source creates no third
// public recovery operation and confers no ability to invoke reset.
func (s *AdminMFAResetActorSource) PrepareApproval(ctx context.Context, intent mfa.AdminMFAResetIntent, request session.GetRequest, csrf session.CSRFToken) (AdminMFAResetActor, error) {
	return s.prepare(ctx, intent, request, csrf, adminMFAResetApprovalAction)
}

func (s *AdminMFAResetActorSource) prepare(ctx context.Context, intent mfa.AdminMFAResetIntent, request session.GetRequest, csrf session.CSRFToken, operation string) (AdminMFAResetActor, error) {
	if ctx == nil || s == nil || s.sessions == nil || intent.Validate() != nil || request.Credential.Kind() != session.CredentialCookie || request.TenantID != intent.Spec().TenantID {
		return AdminMFAResetActor{}, session.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return AdminMFAResetActor{}, err
	}
	bounded, stop := context.WithTimeout(ctx, s.repository.MaximumDuration)
	defer stop()
	observed, err := s.sessions.Get(bounded, request)
	if err != nil {
		return AdminMFAResetActor{}, err
	}
	now := s.clock.Now()
	if err := requireFreshAdminMFAResetActor(observed, now); err != nil {
		return AdminMFAResetActor{}, err
	}
	actor, err := observed.Session.Bindings()
	if err != nil || !adminMFAResetActorIdentityMatches(intent, operation, actor.TenantID, identity.ActorID(actor.UserID)) {
		return AdminMFAResetActor{}, identity.ForbiddenError{}
	}
	if observed.Session.CSRFState().Check(session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version}, csrf, s.csrf) != nil {
		return AdminMFAResetActor{}, identity.ForbiddenError{}
	}
	remember, err := actor.Remember.Bindings()
	factor, factorErr := observed.Session.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil {
		return AdminMFAResetActor{}, identity.ForbiddenError{}
	}
	until := earliestAdminRevokeDeadline(observed.ValidUntil(), actor.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(adminMFAResetActorTOTPMaximumAge))
	if !now.Before(until) {
		return AdminMFAResetActor{}, identity.ForbiddenError{}
	}
	return AdminMFAResetActor{state: &adminMFAResetActorState{source: s, intent: intent, operation: operation, observed: observed, csrf: csrf, until: until}}, nil
}

func adminMFAResetActorIdentityMatches(intent mfa.AdminMFAResetIntent, operation string, tenant identity.TenantID, actor identity.ActorID) bool {
	if intent.Validate() != nil {
		return false
	}
	s := intent.Spec()
	if tenant != s.TenantID {
		return false
	}
	switch operation {
	case adminMFAResetAction:
		return actor == s.AdministratorID
	case adminMFAResetApprovalAction:
		return actor == s.ApproverID && actor != s.AdministratorID && actor != identity.ActorID(s.UserID)
	default:
		return false
	}
}

func requireFreshAdminMFAResetActor(observed session.GetResult, now time.Time) error {
	// now may be database time; the acceptance window belongs to the clock of
	// the service that accepted observed, and the session is judged across.
	if observed.Validate() != nil {
		return identity.ForbiddenError{}
	}
	actor, err := observed.Session.Bindings()
	// The TOTP VerifiedAt is database time; NewSession keeps it at or before
	// IssuedAt, so judging at the session's instant leaves only the age.
	at, atErr := observed.Session.DeadlineInstant(now)
	if atErr != nil {
		return identity.ForbiddenError{}
	}
	lifetime, lifetimeErr := observed.Session.Lifetime(at)
	factor, factorErr := observed.Session.MFAAuthentication().Bindings()
	if err != nil || lifetimeErr != nil || factorErr != nil || !lifetime.Fresh || actor.Authentication.Proof.Method != "password" || actor.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || factor.Method != "totp" || at.Sub(factor.VerifiedAt) >= adminMFAResetActorTOTPMaximumAge {
		return identity.ForbiddenError{}
	}
	return nil
}

// Original returns the exact Get-established observation without refreshing,
// re-reading or renewing it. It is historical input for the MFA typed request,
// not current approval or authorization; ValidateAt/current Work checks remain.
func (a AdminMFAResetActor) Original() (session.GetResult, error) {
	if a.state == nil {
		return session.GetResult{}, identity.ForbiddenError{}
	}
	return a.state.observed, nil
}

// ValidUntil returns the original exclusive minimum cutoff. It is not a lease
// renewal or proof of acceptance. Zero custody returns zero time.
func (a AdminMFAResetActor) ValidUntil() time.Time {
	if a.state == nil {
		return time.Time{}
	}
	return a.state.until
}

// RequireCurrent is a pre-mutation guard for the exact active native command.
// The owning approval/reset contributor must independently authorize policy,
// validate canonical intent/registration and retain its original bounded window.
// Approval's RecordID is its original command ID; reset's RecordID is the target.
// Run before reset erases an actor's own factor/session. Do not call it as a
// post-mutation guard that would reject intentional self-target retirement;
// commit-time original deadline checking remains a separate required check.
//
// Lock order: coordinator tenant serialization and any required ordered session
// write fences precede this method; it takes directory, actor credential and
// authorization, native actor TOTP, then original session/family SHARE fences.
// RequireCSRF must not be followed by an unplanned shared-to-write upgrade.
// No callback, policy provider, outside transaction or session issuance occurs.
func (a AdminMFAResetActor) RequireCurrent(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if ctx == nil || a.state == nil || a.state.source == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registration, _, err := w.FeatureScope(owner)
	p := a.state
	if err != nil || !adminMFAResetActorCommandMatches(p.intent, p.operation, b, registration) {
		return identity.ForbiddenError{}
	}
	original := p.observed.Session
	actor, err := original.Bindings()
	if err != nil || !adminMFAResetActorIdentityMatches(p.intent, p.operation, actor.TenantID, identity.ActorID(actor.UserID)) || b.ActorID != identity.ActorID(actor.UserID) {
		return identity.ForbiddenError{}
	}
	actorBinding := b
	actorBinding.UserID = actor.UserID
	directory, credential, policy, err := OriginalMFAPasswordSessionAdmission(p.source.profile, original, actorBinding)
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
	factor, err := original.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return identity.ForbiddenError{}
	}
	if err := mfapg.RequireAdminMFAResetActorTOTP(ctx, w, owner, command, actor.UserID, factor.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := RequireCSRF(ctx, w, p.source.repository, original, p.csrf, p.source.csrf); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return a.CheckOriginalAt(now)
}

// CheckOriginalAt rechecks only original custody and its exclusive cutoff at
// trusted database time after waits, including before final commit. It performs
// no current factor/session read and cannot renew, authorize or repeat a reset.
func (a AdminMFAResetActor) CheckOriginalAt(now time.Time) error {
	if a.state == nil || !now.Before(a.state.until) {
		return identity.ForbiddenError{}
	}
	return requireFreshAdminMFAResetActor(a.state.observed, now)
}

func adminMFAResetActorCommandMatches(intent mfa.AdminMFAResetIntent, operation string, b identity.CommandBinding, registration kernel.FeatureRegistration) bool {
	if intent.Validate() != nil || b.ActorKind != authorization.SubjectUser || b.OperationID != operation || registration.Operation.Owner != "identity/mfa" || registration.Operation.OperationID != operation || b.ValidateFor(registration.Operation) != nil {
		return false
	}
	s := intent.Spec()
	if b.TenantID != s.TenantID || b.UserID != s.UserID || !adminMFAResetActorIdentityMatches(intent, operation, b.TenantID, b.ActorID) {
		return false
	}
	if operation == adminMFAResetApprovalAction {
		return b.SchemaID == "mfa-admin-reset-approval" && b.RecordID == string(b.CommandID)
	}
	return operation == adminMFAResetAction && b.RecordID == string(s.UserID)
}

// Format prevents diagnostics from traversing source keys or original custody.
func (AdminMFAResetActorSource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFAResetActorSource(redacted)"))
}
func (AdminMFAResetActorSource) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFAResetActorSource) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFAResetActorSource) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFAResetActorSource(redacted)")
}
func (AdminMFAResetActor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFAResetActor(redacted)"))
}
func (AdminMFAResetActor) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (AdminMFAResetActor) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (AdminMFAResetActor) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFAResetActor(redacted)")
}
