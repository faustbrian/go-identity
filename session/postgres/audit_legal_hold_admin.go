package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const auditLegalHoldSubject = "audit_retention_legal_hold"

// auditLegalHoldReleaseLabel separates release command IDs derived from
// ReleaseKey from any other HMAC use of that key.
const auditLegalHoldReleaseLabel = "identity.audit-retention.legal-hold.release.v1"

// AuditLegalHoldAdministratorConfig selects the native legal-hold operator.
// RequestKeys supplies the trusted policy for request-key mapping, admission
// and recovery of keyed create and update. ReleaseKey derives one command ID
// per tenant, hold, expected version, administrator and session, so the same
// session repeating a release replays its original receipt without an
// Idempotency-Key. Authorities and Reasons are the
// safe codes a hold may carry.
type AuditLegalHoldAdministratorConfig struct {
	Source      SessionServiceConfig
	Coordinator kernel.CoordinatorConfig
	RequestKeys kernel.RequestKeyConfig
	CSRF        session.CSRFKey
	PolicyID    string
	Authorities []string
	Reasons     []string
	ReleaseKey  [32]byte
}

// Format prevents diagnostics from traversing deployment custody.
func (AuditLegalHoldAdministratorConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AuditLegalHoldAdministratorConfig(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (AuditLegalHoldAdministratorConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditLegalHoldAdministrator borrows a primary pool, the MFA session reader
// and the Audit policy store. Each command authenticates a fresh
// password/TOTP privacy administrator and rechecks that authority inside the
// hold transaction. It owns no pruning, planning or HTTP routing.
type AuditLegalHoldAdministrator struct {
	pool   *database.Pool
	source *session.SessionService
	store  *auditpg.RetentionPolicyStore
	config AuditLegalHoldAdministratorConfig
}

// Format prevents diagnostics from traversing deployment custody.
func (*AuditLegalHoldAdministrator) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AuditLegalHoldAdministrator(redacted)"))
}

// NewAuditLegalHoldAdministrator validates the composition after audit
// migration 13 and LegalHoldPrivilegeSQL are applied. It changes no state.
func NewAuditLegalHoldAdministrator(pool *database.Pool, config AuditLegalHoldAdministratorConfig) (*AuditLegalHoldAdministrator, error) {
	if pool == nil || !scopeID(config.PolicyID) || config.RequestKeys.Policy.PolicyVersion == 0 ||
		nilIssueDependency(config.RequestKeys.Policy.Authorization) || config.CSRF.Version() == 0 || config.ReleaseKey == ([32]byte{}) ||
		config.Coordinator.MaximumDuration < time.Millisecond || config.Coordinator.MaximumDuration > 30*time.Second {
		return nil, session.ErrInvalidInput
	}
	source, err := NewMFAPasswordSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	store, err := auditpg.NewRetentionPolicyStore(pool.Raw())
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	config.Authorities, config.Reasons = slices.Clone(config.Authorities), slices.Clone(config.Reasons)
	policy := config.RequestKeys.Policy
	config.Coordinator.QueryPolicy, config.Coordinator.AdmissionPolicy = &policy, &policy
	owner := &AuditLegalHoldAdministrator{pool: pool, source: source, store: store, config: config}
	if _, _, _, err := owner.coordinator(&auditLegalHoldAdmission{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// AuditLegalHoldChangeRequest creates a hold (Change.ExpectedVersion zero) or
// replaces the active hold at Change.ExpectedVersion, under one client key.
// The actor and tenant always come from the native session cookie.
type AuditLegalHoldChangeRequest struct {
	Source session.GetRequest
	CSRF   session.CSRFToken
	Key    identity.IdempotencyKey
	HoldID string
	Change auditpg.LegalHoldChange
}

// Format prevents diagnostics from traversing request custody.
func (AuditLegalHoldChangeRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AuditLegalHoldChangeRequest(redacted)"))
}

// MarshalJSON denies implicit request export.
func (AuditLegalHoldChangeRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditLegalHoldReleaseRequest releases the active hold at
// Release.ExpectedVersion. It carries no client key: the command ID is
// derived from the tenant, hold and version.
type AuditLegalHoldReleaseRequest struct {
	Source  session.GetRequest
	CSRF    session.CSRFToken
	HoldID  string
	Release auditpg.LegalHoldRelease
}

// Format prevents diagnostics from traversing request custody.
func (AuditLegalHoldReleaseRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AuditLegalHoldReleaseRequest(redacted)"))
}

// MarshalJSON denies implicit request export.
func (AuditLegalHoldReleaseRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// auditLegalHoldCommand is the closed operation one admission executes.
type auditLegalHoldCommand struct {
	registration kernel.FeatureRegistration
	holdID       string
	key          identity.IdempotencyKey
	change       auditpg.LegalHoldChange
	release      *auditpg.LegalHoldRelease
}

func (c auditLegalHoldCommand) expectedVersion() uint64 {
	if c.release != nil {
		return c.release.ExpectedVersion
	}
	return c.change.ExpectedVersion
}

// Create accepts one new hold, or recovers the original receipt for the same
// key and intent. An expiry not after the session clock is InvalidInput.
// admit is a trusted transport's admission callback, invoked once for the
// verified actor after fresh authentication, CSRF and policy checks and before
// any request-key work or mutation; nil is invalid and its denial propagates.
func (s *AuditLegalHoldAdministrator) Create(ctx context.Context, req AuditLegalHoldChangeRequest, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if req.Change.ExpectedVersion != 0 {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	return s.run(ctx, req.Source, req.CSRF, auditLegalHoldCommand{registration: kernel.AuditRetentionLegalHoldCreateRegistration(), holdID: req.HoldID, key: req.Key, change: req.Change}, admit)
}

// Update replaces the active hold at the expected version, or recovers the
// original receipt for the same key and intent.
func (s *AuditLegalHoldAdministrator) Update(ctx context.Context, req AuditLegalHoldChangeRequest, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if req.Change.ExpectedVersion == 0 {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	return s.run(ctx, req.Source, req.CSRF, auditLegalHoldCommand{registration: kernel.AuditRetentionLegalHoldUpdateRegistration(), holdID: req.HoldID, key: req.Key, change: req.Change}, admit)
}

// Release terminally releases the active hold at the expected version. A
// repeat by the same actor replays the original receipt; a release of a
// version that is no longer active conflicts.
func (s *AuditLegalHoldAdministrator) Release(ctx context.Context, req AuditLegalHoldReleaseRequest, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if req.Release.ExpectedVersion == 0 {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	release := req.Release
	return s.run(ctx, req.Source, req.CSRF, auditLegalHoldCommand{registration: kernel.AuditRetentionLegalHoldReleaseRegistration(), holdID: req.HoldID, release: &release}, admit)
}

func (s *AuditLegalHoldAdministrator) run(ctx context.Context, source session.GetRequest, csrf session.CSRFToken, cmd auditLegalHoldCommand, admit func(context.Context, identity.UserID) error) (out identity.CommandResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = identity.CommandResult{}, session.ErrUnavailable
		}
	}()
	if s == nil || s.source == nil || ctx == nil || admit == nil || source.Credential.Kind() != session.CredentialCookie || !s.validCommand(cmd) {
		return out, session.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	admission, window, stop, err := s.admit(bounded, source, csrf, cmd)
	if err != nil {
		return out, err
	}
	defer stop()
	if err := admit(window, admission.actor.UserID); err != nil {
		return out, err
	}
	if err := admission.eligible(window); err != nil {
		return out, err
	}
	if cmd.release == nil && !cmd.change.ExpiresAt.IsZero() && !cmd.change.ExpiresAt.After(s.config.Source.Validation.Clock.Now()) {
		return out, identity.InvalidInputError{Field: "legal_hold_expires_at"}
	}
	coordinator, registry, phase, err := s.coordinator(admission)
	if err != nil {
		return out, err
	}
	return admission.execute(window, coordinator, registry, phase)
}

func (s *AuditLegalHoldAdministrator) validCommand(cmd auditLegalHoldCommand) bool {
	if len(cmd.holdID) == 0 || len(cmd.holdID) > 128 {
		return false
	}
	if cmd.release != nil {
		return cmd.key == (identity.IdempotencyKey{}) && slices.Contains(s.config.Authorities, cmd.release.Authority) && slices.Contains(s.config.Reasons, cmd.release.Reason)
	}
	return cmd.key != (identity.IdempotencyKey{}) && slices.Contains(s.config.Authorities, cmd.change.Authority) && slices.Contains(s.config.Reasons, cmd.change.Reason)
}

func (s *AuditLegalHoldAdministrator) admit(ctx context.Context, source session.GetRequest, csrf session.CSRFToken, cmd auditLegalHoldCommand) (*auditLegalHoldAdmission, context.Context, context.CancelFunc, error) {
	observed, err := s.source.Get(ctx, source)
	if err != nil {
		return nil, nil, nil, err
	}
	now := s.config.Source.Validation.Clock.Now()
	if err := requireFreshArchiveHoldActor(observed, now); err != nil {
		return nil, nil, nil, err
	}
	actor, err := observed.Session.Bindings()
	if err != nil || actor.TenantID != source.TenantID || observed.Session.CSRFState().Check(
		session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version}, csrf, s.config.CSRF) != nil {
		return nil, nil, nil, identity.ForbiddenError{}
	}
	remember, rememberErr := actor.Remember.Bindings()
	factor, factorErr := observed.Session.MFAAuthentication().Bindings()
	if rememberErr != nil || factorErr != nil {
		return nil, nil, nil, identity.ForbiddenError{}
	}
	window, stop, err := archiveHoldOriginalWindow(ctx, now, observed.ValidUntil(), actor.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(archiveHoldTOTPMaximumAge))
	if err != nil {
		return nil, nil, nil, err
	}
	caller := authorization.DecisionContext{
		PolicyRevision: authorization.Revision(s.config.RequestKeys.Policy.PolicyVersion),
		Request: authorization.Request{Tenant: authorization.TenantID(actor.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor.UserID)},
			Action: authorization.Action(cmd.registration.Operation.OperationID), Resource: authorization.Resource{Type: auditLegalHoldSubject, ID: authorization.ResourceID(cmd.holdID)}},
	}
	p := &auditLegalHoldAdmission{owner: s, observed: observed, actor: actor, csrf: csrf, caller: caller, cmd: cmd}
	if err := p.eligible(window); err != nil {
		stop()
		return nil, nil, nil, err
	}
	return p, window, stop, nil
}

func (s *AuditLegalHoldAdministrator) coordinator(p *auditLegalHoldAdmission) (*kernel.Coordinator, *kernel.ContributorRegistry, *auditpg.LegalHoldContributor, error) {
	domain, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.config.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, nil, err
	}
	// The hold owner extends the policy-update owner, which this operator
	// never invokes; its reasons only satisfy that owner's construction.
	policy, err := auditpg.NewRetentionPolicyUpdateContributor(auditpg.RetentionPolicyUpdateConfig{Audit: auditpg.Config{}, Reasons: s.config.Reasons})
	if err != nil {
		return nil, nil, nil, err
	}
	phase, err := auditpg.NewLegalHoldContributor(auditpg.LegalHoldConfig{Policy: policy, Authorities: s.config.Authorities, Reasons: s.config.Reasons}, p.requireCurrent)
	if err != nil {
		return nil, nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, phase, outbox})
	if err != nil {
		return nil, nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	return coordinator, registry, phase, err
}

// releaseCommandID derives the command ID for one administrator session's
// release of a hold version. The same session repeating the release replays
// its original receipt; a refused or aborted attempt binds only that session,
// so a fresh session or another administrator can still release the version.
func (s *AuditLegalHoldAdministrator) releaseCommandID(tenant identity.TenantID, hold string, version uint64, actor identity.UserID, session string) (identity.CommandID, error) {
	mac := hmac.New(sha256.New, s.config.ReleaseKey[:])
	for _, part := range [][]byte{[]byte(auditLegalHoldReleaseLabel), []byte(tenant), []byte(hold), []byte(actor), []byte(session)} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(part))) // #nosec G115 -- the parts are a constant label, a session tenant ID and a hold ID of at most 128 bytes.
		_, _ = mac.Write(length[:])
		_, _ = mac.Write(part)
	}
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], version)
	_, _ = mac.Write(encoded[:])
	sum := mac.Sum(nil)
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(sum[:16]))
}
