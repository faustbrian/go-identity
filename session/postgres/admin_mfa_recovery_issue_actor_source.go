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

const adminMFARecoveryIssueAction = "identity.admin.mfa-recovery-issue"
const adminMFARecoveryIssueApprovalAction = "identity.mfa.admin-recovery-issue-approval"

// AdminMFARecoveryIssueActorSource authenticates actual cookie/CSRF possession
// through the native password-primary MFA reader. This first explicit local
// composition supports the incumbent password+TOTP administration freshness
// profile only, not a global MFA restriction. Other profiles never fall back.
// No policy call, approval, command, capability, recipient or session is created.
type AdminMFARecoveryIssueActorSource struct {
	sessions   *session.SessionService
	profile    IdentifierAdmissionConfig
	repository Config
	clock      session.IssuerClock
	csrf       session.CSRFKey
}

// NewAdminMFARecoveryIssueActorSource selects the actual native MFA password
// session reader, never the password-only reader or caller-built GetResult.
// Construction performs no IO; pool/history/key ownership remains external.
func NewAdminMFARecoveryIssueActorSource(pool *database.Pool, config SessionServiceConfig, csrf session.CSRFKey) (*AdminMFARecoveryIssueActorSource, error) {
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
	return &AdminMFARecoveryIssueActorSource{sessions: sessions, profile: profile, repository: config.Repository, clock: config.Validation.Clock, csrf: csrf}, nil
}

// AdminMFARecoveryIssueActor retains source-established original custody, never
// a reusable cookie/bearer. Approver credentials stay in their own capture
// invocation; the recovery administrator never receives them. Zero denies and
// copies cannot refresh the observation or extend its original deadline.
type AdminMFARecoveryIssueActor struct {
	state *adminMFARecoveryIssueActorState
}
type adminMFARecoveryIssueActorState struct {
	source    *AdminMFARecoveryIssueActorSource
	intent    mfa.AdminMFARecoveryIssueIntent
	operation string
	observed  session.GetResult
	csrf      session.CSRFToken
	until     time.Time
}

// PrepareIssue authenticates only the recovery administrator's own cookie and
// CSRF. Independently captured issue approval and reset commit are other owners.
func (s *AdminMFARecoveryIssueActorSource) PrepareIssue(ctx context.Context, intent mfa.AdminMFARecoveryIssueIntent, request session.GetRequest, csrf session.CSRFToken) (AdminMFARecoveryIssueActor, error) {
	return s.prepare(ctx, intent, request, csrf, adminMFARecoveryIssueAction)
}

// PrepareApproval authenticates only the distinct non-target approver's own
// cookie and CSRF. This internal admission grants no approval or issue access.
func (s *AdminMFARecoveryIssueActorSource) PrepareApproval(ctx context.Context, intent mfa.AdminMFARecoveryIssueIntent, request session.GetRequest, csrf session.CSRFToken) (AdminMFARecoveryIssueActor, error) {
	return s.prepare(ctx, intent, request, csrf, adminMFARecoveryIssueApprovalAction)
}

func (s *AdminMFARecoveryIssueActorSource) prepare(ctx context.Context, intent mfa.AdminMFARecoveryIssueIntent, request session.GetRequest, csrf session.CSRFToken, operation string) (AdminMFARecoveryIssueActor, error) {
	if ctx == nil || s == nil || s.sessions == nil || intent.Validate() != nil || request.Credential.Kind() != session.CredentialCookie || request.TenantID != intent.Spec().TenantID {
		return AdminMFARecoveryIssueActor{}, session.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return AdminMFARecoveryIssueActor{}, err
	}
	bounded, stop := context.WithTimeout(ctx, s.repository.MaximumDuration)
	defer stop()
	observed, err := s.sessions.Get(bounded, request)
	if err != nil {
		return AdminMFARecoveryIssueActor{}, err
	}
	now := s.clock.Now()
	// This shares only the incumbent password+TOTP freshness rule, not reset
	// intent, actor roles, approval custody or an operation allowlist.
	if err := requireFreshAdminMFAResetActor(observed, now); err != nil {
		return AdminMFARecoveryIssueActor{}, err
	}
	actor, err := observed.Session.Bindings()
	if err != nil || !adminMFARecoveryIssueActorIdentityMatches(intent, operation, actor.TenantID, identity.ActorID(actor.UserID)) {
		return AdminMFARecoveryIssueActor{}, identity.ForbiddenError{}
	}
	if observed.Session.CSRFState().Check(session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version}, csrf, s.csrf) != nil {
		return AdminMFARecoveryIssueActor{}, identity.ForbiddenError{}
	}
	remember, err := actor.Remember.Bindings()
	factor, factorErr := observed.Session.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil {
		return AdminMFARecoveryIssueActor{}, identity.ForbiddenError{}
	}
	until := earliestAdminRevokeDeadline(observed.ValidUntil(), actor.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(adminMFAResetActorTOTPMaximumAge))
	if !now.Before(until) {
		return AdminMFARecoveryIssueActor{}, identity.ForbiddenError{}
	}
	return AdminMFARecoveryIssueActor{state: &adminMFARecoveryIssueActorState{source: s, intent: intent, operation: operation, observed: observed, csrf: csrf, until: until}}, nil
}

func adminMFARecoveryIssueActorIdentityMatches(intent mfa.AdminMFARecoveryIssueIntent, operation string, tenant identity.TenantID, actor identity.ActorID) bool {
	if intent.Validate() != nil || tenant != intent.Spec().TenantID {
		return false
	}
	s := intent.Spec()
	switch operation {
	case adminMFARecoveryIssueAction:
		return actor == s.AdministratorID
	case adminMFARecoveryIssueApprovalAction:
		return actor == s.ApproverID && actor != s.AdministratorID && actor != identity.ActorID(s.UserID)
	default:
		return false
	}
}

// Original returns the exact Get-established observation, without reading or
// renewing it. It is not current approval, policy or reset-commit evidence.
func (a AdminMFARecoveryIssueActor) Original() (session.GetResult, error) {
	if a.state == nil {
		return session.GetResult{}, identity.ForbiddenError{}
	}
	return a.state.observed, nil
}

// ValidUntil returns the original exclusive minimum cutoff, never a new lease.
func (a AdminMFARecoveryIssueActor) ValidUntil() time.Time {
	if a.state == nil {
		return time.Time{}
	}
	return a.state.until
}

// RequireCurrent admits only this actor's exact named live native invocation.
// The MFA owner must include AdminMFARecoveryIssueActorIntentField exactly once
// and separately establish current policy, independently captured issue approval
// and committed original reset/channel custody. This guard creates none of them.
//
// Lock order: coordinator tenant and ordered session write fences first, then
// actor directory, credential, authorization, TOTP, original session/family CSRF,
// and finally database time. Do not follow SHARE session locks with an unplanned
// write upgrade. No outside transaction, callback or policy provider is invoked.
// Every error must abort the owning native callback/transaction.
func (a AdminMFARecoveryIssueActor) RequireCurrent(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if ctx == nil || a.state == nil || a.state.source == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registration, _, err := w.FeatureScope(owner)
	p := a.state
	if err != nil || !adminMFARecoveryIssueActorCommandMatches(p.intent, p.operation, b, registration) {
		return identity.ForbiddenError{}
	}
	original := p.observed.Session
	actor, err := original.Bindings()
	if err != nil || !adminMFARecoveryIssueActorIdentityMatches(p.intent, p.operation, actor.TenantID, identity.ActorID(actor.UserID)) || b.ActorID != identity.ActorID(actor.UserID) {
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
	if err := mfapg.RequireAdminMFARecoveryIssueActorTOTP(ctx, w, owner, command, p.intent, actor.UserID, factor.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}); err != nil {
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

// CheckOriginalAt checks only retained original custody at trusted database time
// after waits and before final commit. It does not refresh or read current rows.
func (a AdminMFARecoveryIssueActor) CheckOriginalAt(now time.Time) error {
	if a.state == nil || !now.Before(a.state.until) {
		return identity.ForbiddenError{}
	}
	return requireFreshAdminMFAResetActor(a.state.observed, now)
}

func adminMFARecoveryIssueActorCommandMatches(intent mfa.AdminMFARecoveryIssueIntent, operation string, b identity.CommandBinding, registration kernel.FeatureRegistration) bool {
	if intent.Validate() != nil || registration.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return false
	}
	if b.ActorKind != authorization.SubjectUser || b.OperationID != operation || b.ValidateFor(registration.Operation) != nil {
		return false
	}
	s := intent.Spec()
	if b.TenantID != s.TenantID || b.UserID != s.UserID || b.CommandID == s.ResetCommandID || !adminMFARecoveryIssueActorIdentityMatches(intent, operation, b.TenantID, b.ActorID) {
		return false
	}
	expected := identity.FeatureOperation{Owner: "identity/mfa", OperationID: operation, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	switch operation {
	case adminMFARecoveryIssueApprovalAction:
		expected.SchemaID = "mfa-admin-recovery-issue-approval"
		return registration.Operation == expected && b.RecordID == string(b.CommandID)
	case adminMFARecoveryIssueAction:
		expected.SchemaID = "mfa-admin-recovery-issue"
		expected.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		return registration.Operation == expected && b.RecordID == string(s.UserID)
	default:
		return false
	}
}

func (AdminMFARecoveryIssueActorSource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFARecoveryIssueActorSource(redacted)"))
}
func (AdminMFARecoveryIssueActorSource) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFARecoveryIssueActorSource) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFARecoveryIssueActorSource) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFARecoveryIssueActorSource(redacted)")
}
func (AdminMFARecoveryIssueActor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFARecoveryIssueActor(redacted)"))
}
func (AdminMFARecoveryIssueActor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFARecoveryIssueActor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFARecoveryIssueActor) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFARecoveryIssueActor(redacted)")
}
