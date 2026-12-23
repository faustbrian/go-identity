package postgres

import (
	"context"
	"fmt"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// ProfileUpdateConfig selects the exact ordinary password-cookie authority
// profile, native self-field/redaction policy and existing command coordinator.
// Install the kernel profile, session, credential and authorization migrations.
// The reader must be this deployment's primary ordinary-session owner. All
// dependencies are borrowed, bounded and safe for concurrent calls.
type ProfileUpdateConfig struct {
	Sessions              *session.SessionService
	Session               Config
	Admission             IdentifierAdmissionConfig
	CSRFKeys              []session.CSRFKey
	Profile               identity.ProfileConfig
	Authorize             authorization.Service
	Redact                identity.RedactFunc
	Coordinator           kernel.CoordinatorConfig
	AuditRetentionVersion uint64
}

func (ProfileUpdateConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.ProfileUpdateConfig(redacted)"))
}
func (ProfileUpdateConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (ProfileUpdateConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// ProfileUpdateService owns primary authentication and original-session CSRF
// fencing on the same Work as profile mutation and its audit/outbox receipt.
// It starts no goroutines and never owns the pool. Concurrent calls hold private
// immutable session/token admission; no raw credential is persisted.
type ProfileUpdateService struct {
	config      ProfileUpdateConfig
	native      *Repository
	domain      *kernel.Repository
	coordinator *kernel.Coordinator
}

// NewProfileUpdateService validates the native composition without I/O. Only
// single-factor ordinary password cookies are selected; other authentication
// dimensions fail closed rather than dropping required authority checks.
func NewProfileUpdateService(pool *database.Pool, c ProfileUpdateConfig) (*ProfileUpdateService, error) {
	invalid := identity.InvalidInputError{Field: "session_profile_update"}
	if !c.Sessions.Configured() || !c.Admission.valid() || c.Admission.AuthenticationMethod != "password" || c.Admission.CredentialKind != identity.CredentialPassword || c.Admission.CredentialOwner != "identity/password" || !validSchema(c.Session.Schema) || c.Session.MaximumDuration <= 0 || c.Session.MaximumDuration > time.Minute || c.AuditRetentionVersion == 0 || len(c.CSRFKeys) < 1 || len(c.CSRFKeys) > 4 {
		return nil, invalid
	}
	for i, key := range c.CSRFKeys {
		if key.Version() == 0 {
			return nil, invalid
		}
		for _, prior := range c.CSRFKeys[:i] {
			if prior.Version() == key.Version() {
				return nil, invalid
			}
		}
	}
	c.CSRFKeys = append([]session.CSRFKey(nil), c.CSRFKeys...)
	native, err := NewRepository(pool, c.Session)
	if err != nil {
		return nil, err
	}
	fields := c.Profile.Fields
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: fields.Query.MaximumDuration, AttributeSchemas: []identity.AttributeSchema{fields.Schema}, ProfileSchema: kernel.ProfileSchemaRef{ID: fields.Schema.ID, Version: fields.Schema.Version}})
	if err != nil {
		return nil, err
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audit, lifecycle})
	if err != nil {
		return nil, err
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, c.Coordinator)
	if err != nil {
		return nil, err
	}
	owner, err := kernel.NewProfileUnitOfWork(coordinator, domain, kernel.CreationUnitOfWorkConfig{RetentionPolicyVersion: c.AuditRetentionVersion})
	if err != nil {
		return nil, err
	}
	// Freeze/validate field, image and policy configuration through the core owner.
	if _, err = identity.NewProfileService(domain, owner, c.Authorize, c.Redact, c.Profile); err != nil {
		return nil, err
	}
	return &ProfileUpdateService{config: c, native: native, domain: domain, coordinator: coordinator}, nil
}

// ProfileUpdate authenticates the unchanged cookie on primary and derives its
// subject and policy context. Original authority, session/family and CSRF are
// share-locked before the CAS and checked at final commit. Terminal keyed
// replay is historic profile metadata under current output policy, never new
// login authority. A stale version cannot overwrite a later update.
func (s *ProfileUpdateService) ProfileUpdate(ctx context.Context, req session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
	if s == nil || ctx == nil || req.Credential.Kind() != session.CredentialCookie {
		return identity.ProfileUpdateResult{}, session.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Profile.Fields.Query.MaximumDuration)
	defer cancel()
	observed, err := s.config.Sessions.Get(bounded, session.GetRequest{TenantID: req.TenantID, Credential: req.Credential})
	if err != nil {
		return identity.ProfileUpdateResult{}, err
	}
	now := s.config.Profile.Fields.Query.Clock.Now()
	if observed.ValidateAt(now) != nil {
		return identity.ProfileUpdateResult{}, identity.ForbiddenError{}
	}
	b, err := observed.Session.Bindings()
	if err != nil || b.TenantID != req.TenantID {
		return identity.ProfileUpdateResult{}, identity.ForbiddenError{}
	}
	key, err := selectRevokeCSRFKey(observed.Session, req.CSRF, s.config.CSRFKeys)
	if err != nil {
		return identity.ProfileUpdateResult{}, identity.ForbiddenError{}
	}
	bounded, stopPrimary, err := sessionPrimaryDeadline(bounded, s.native, s.config.Profile.Fields.Query.MaximumDuration, observed.ValidUntil())
	if err != nil {
		return identity.ProfileUpdateResult{}, err
	}
	defer stopPrimary()
	admission := &profileUpdateAdmission{observed: observed, token: req.CSRF, key: key, config: s.config.Session, profile: s.config.Admission}
	uow, err := kernel.NewSessionProfileUnitOfWork(s.coordinator, s.domain, kernel.CreationUnitOfWorkConfig{RetentionPolicyVersion: s.config.AuditRetentionVersion}, admission)
	if err != nil {
		return identity.ProfileUpdateResult{}, err
	}
	owner, err := identity.NewProfileService(s.domain, uow, s.config.Authorize, s.config.Redact, s.config.Profile)
	if err != nil {
		return identity.ProfileUpdateResult{}, err
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.Profile.Fields.Query.PolicyVersion), CorrelationID: string(req.CommandID), Request: authorization.Request{Tenant: authorization.TenantID(req.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)}, Action: "identity.profile.update", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
	return owner.ProfileUpdate(bounded, identity.ProfileUpdateRequest{TenantID: req.TenantID, Context: caller, CommandID: req.CommandID, ExpectedVersion: req.ExpectedVersion, SchemaVersion: s.config.Profile.Fields.Schema.Version, Name: req.Name, Image: req.Image, AdditionalFields: req.AdditionalFields})
}

type profileUpdateAdmission struct {
	observed session.GetResult
	token    session.CSRFToken
	key      session.CSRFKey
	config   Config
	profile  IdentifierAdmissionConfig
}

func (a *profileUpdateAdmission) CheckProfileUpdate(ctx context.Context, h kernel.ProfileAdmissionWork) error {
	c, _, err := h.Command()
	if err != nil {
		return err
	}
	s, err := a.observed.Session.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	directory, credential, policy, err := sessionAdmissionBindings(a.profile, a.observed.Session, c.Binding, s.SessionID, s.Version)
	if err != nil {
		return err
	}
	if err = h.RequireActiveDirectoryAuthority(ctx, directory); err != nil {
		return err
	}
	if _, err = h.RequireActiveCredential(ctx, credential); err != nil {
		return err
	}
	if err = h.RequireActiveUserAuthorization(ctx, policy); err != nil {
		return err
	}
	if err = RequireCSRF(ctx, h, a.config, a.observed.Session, a.token, a.key); err != nil {
		return err
	}
	now, err := h.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if admittedAcross(a.observed, now) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (ProfileUpdateService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.ProfileUpdateService(redacted)"))
}
func (ProfileUpdateService) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (ProfileUpdateService) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
