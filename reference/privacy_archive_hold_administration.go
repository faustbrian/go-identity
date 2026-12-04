package reference

import (
	"context"
	"fmt"
	"os"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// PrivacyArchiveHoldAdministrationConfiguration selects a private local
// archive root and the policy's allowed reasons. The caller retains the root
// and all archive readers must share its durable fence. No HTTP is selected.
type PrivacyArchiveHoldAdministrationConfiguration struct {
	ArchiveRoot  *os.Root
	EvidenceKeys []identity.PrivacyExportEvidenceKey
	Reasons      []string
	// EnableErasure selects the direct worker handle after the attempt migration.
	// It shares this archive root and does not start a worker.
	EnableErasure bool
}

func (PrivacyArchiveHoldAdministrationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.PrivacyArchiveHoldAdministrationConfiguration(redacted)"))
}

func (PrivacyArchiveHoldAdministrationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AdminPrivacyArchiveHoldRequest uses the administrator's original password/TOTP
// cookie and synchronizer. UserID selects only the subject of the hold.
type AdminPrivacyArchiveHoldRequest struct {
	TenantID        identity.TenantID
	Bearer          authentication.BearerCredential
	CSRF            session.CSRFToken
	Key             identity.IdempotencyKey
	UserID          identity.UserID
	ExpectedVersion uint64
	Reason          string
}

func (AdminPrivacyArchiveHoldRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.AdminPrivacyArchiveHoldRequest(redacted)"))
}

func (AdminPrivacyArchiveHoldRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyArchiveHoldAdministrationService borrows the active Reference graph.
// Place and Release return safe primary receipts only after required storage
// fencing. They never erase or republish an archive.
type PrivacyArchiveHoldAdministrationService struct{ state *storeState }

type privacyArchiveHoldOwners struct {
	admin   *sessionpg.PrivacyArchiveHoldAdministrator
	erasure *privacyArchiveErasureState
}

func validatePrivacyArchiveHoldAdministrationSelection(c StoreConfiguration) error {
	selected := c.PrivacyArchiveHoldAdministration
	if selected == nil && !c.RetainPrivacyArchiveHoldHistory && !c.RetainPrivacyArchiveErasureHistory {
		return nil
	}
	if selected != nil && selected.EnableErasure && !localPrivacyArchiveErasureSupported {
		return identity.InvalidInputError{Field: "reference_archive_erasure_platform"}
	}
	if c.OTP == nil || c.Delivery == nil || c.ProviderDiscovery != nil || c.OAuthWorkload != nil {
		return identity.InvalidInputError{Field: "reference_archive_hold_history"}
	}
	if selected != nil && (!localPrivacyExportStorageSupported || c.Session == nil || c.PasswordSignin == nil ||
		c.PasswordSignin.TOTP == nil || c.PasswordSignin.Native.Transport != password.CookieSignin || selected.ArchiveRoot == nil) {
		return identity.InvalidInputError{Field: "reference_archive_hold_administration"}
	}
	return nil
}

func composePrivacyArchiveHoldAdministration(c StoreConfiguration, d ReferenceDependencies) (*privacyArchiveHoldOwners, error) {
	n := c.PrivacyArchiveHoldAdministration
	if n == nil {
		return nil, nil
	}
	archives, err := newPrivacyArchiveFileStore(n.ArchiveRoot, nil)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_archive_hold_root"}
	}
	ordinary, login := c.Session.Native, c.PasswordSignin.Native
	validation := ordinary.Validation
	validation.Clock = ordinary.Execution.Clock
	admin, err := sessionpg.NewPrivacyArchiveHoldAdministrator(d.PostgreSQL, sessionpg.PrivacyArchiveHoldAdministratorConfig{
		Source:      sessionpg.SessionServiceConfig{Repository: ordinary.Execution.Repository, Profile: login.Profile, Validation: validation},
		Coordinator: c.OTP.Coordinator, RequestKeys: c.OTP.RequestKeys, CSRF: login.CSRFKey, PolicyID: "reference-privacy-archive-hold",
		PolicyVersion: c.OTP.RequestKeys.Policy.PolicyVersion, AuditRetentionVersion: ordinary.Execution.AuditRetentionVersion,
		Reasons: n.Reasons, EvidenceKeys: n.EvidenceKeys, Fence: archives.advanceErasureHold,
	})
	if err != nil {
		return nil, err
	}
	state := &privacyArchiveHoldOwners{admin: admin}
	if !n.EnableErasure {
		return state, nil
	}
	// This store resumes erasure only. It never leases an export job, so
	// its unused claim windows must not constrain the OTP command lease.
	store, err := kernel.NewPrivacyExportWorkerStore(d.PostgreSQL, kernel.PrivacyExportWorkerStoreConfig{
		MaximumDuration: c.OTP.Coordinator.MaximumDuration, LeaseDuration: time.Second, JobDuration: time.Second,
		EvidenceKeys: n.EvidenceKeys,
	})
	if err != nil {
		return nil, err
	}
	storage := &localPrivacyArchiveErasureStorage{archives: archives}
	consumer, err := kernel.NewPrivacyExportErasureConsumer(store, storage)
	if err != nil {
		return nil, err
	}
	state.erasure = &privacyArchiveErasureState{store: store, native: consumer, storage: storage}
	return state, nil
}

// PrivacyArchiveHoldAdministration returns the selected direct-Go handle.
func (f FeatureSet) PrivacyArchiveHoldAdministration() (*PrivacyArchiveHoldAdministrationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.privacyArchiveHold == nil {
		return nil, identity.UnavailableError{}
	}
	return &PrivacyArchiveHoldAdministrationService{state: f.state}, nil
}

// Place durably fences this subject's archive before primary hold placement.
func (s *PrivacyArchiveHoldAdministrationService) Place(ctx context.Context, req AdminPrivacyArchiveHoldRequest) (identity.CommandResult, error) {
	return s.change(ctx, req, true, nil)
}

// Release checks the exact committed primary release before advancing the
// storage fence. Earlier published downloads stay denied.
func (s *PrivacyArchiveHoldAdministrationService) Release(ctx context.Context, req AdminPrivacyArchiveHoldRequest) (identity.CommandResult, error) {
	return s.change(ctx, req, false, nil)
}

func (s *PrivacyArchiveHoldAdministrationService) change(ctx context.Context, req AdminPrivacyArchiveHoldRequest, held bool, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if s == nil || s.state == nil {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	owner := s.state.features.privacyArchiveHold
	if owner == nil {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	token, err := session.ParseToken(req.Bearer.Token())
	if err != nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	native := sessionpg.PrivacyArchiveHoldRequest{
		Source: session.GetRequest{TenantID: req.TenantID, Credential: credential}, CSRF: req.CSRF, Key: req.Key,
		Subject: req.UserID, ExpectedVersion: req.ExpectedVersion, Reason: req.Reason,
	}
	if admit != nil {
		return owner.admin.ChangeWithAdmission(work, native, held, admit)
	}
	return owner.admin.Change(work, native, held)
}
