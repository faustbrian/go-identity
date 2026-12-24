package reference

import (
	"context"
	"fmt"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// AuditLegalHoldAdministrationConfiguration selects the direct Go legal-hold
// operator. RequestKeys must select a dedicated, current deployment policy
// for the three hold operations, native admission and receipt recovery.
// Authorities and Reasons are the safe codes a hold may carry. ReleaseKey
// derives the per-version release command IDs; keep it stable.
type AuditLegalHoldAdministrationConfiguration struct {
	RequestKeys kernel.RequestKeyConfig
	Authorities []string
	Reasons     []string
	ReleaseKey  [32]byte
}

func (AuditLegalHoldAdministrationConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditLegalHoldAdministrationConfiguration(redacted)"))
}

func (AuditLegalHoldAdministrationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditLegalHoldRequest carries the original password/TOTP cookie and CSRF
// and one hold command. Operation selects create, update or release;
// IdempotencyKey is set for create and update and zero for release.
type AuditLegalHoldRequest struct {
	Operation       AuditLegalHoldOperation
	TenantID        identity.TenantID
	Bearer          authentication.BearerCredential
	CSRF            session.CSRFToken
	IdempotencyKey  identity.IdempotencyKey
	HoldID          string
	ExpectedVersion uint64
	Authority       string
	Reason          string
	Scope           auditpg.LegalHoldScope
	ExpiresAt       time.Time
}

func (AuditLegalHoldRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditLegalHoldRequest(redacted)"))
}

func (AuditLegalHoldRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditLegalHoldOperation selects one hold command.
type AuditLegalHoldOperation uint8

const (
	// AuditLegalHoldCreate creates a hold.
	AuditLegalHoldCreate AuditLegalHoldOperation = iota + 1
	// AuditLegalHoldUpdate replaces the active hold version.
	AuditLegalHoldUpdate
	// AuditLegalHoldRelease releases the active hold version.
	AuditLegalHoldRelease
)

// AuditLegalHoldResult identifies the committed hold version and its
// protected audit.
type AuditLegalHoldResult struct {
	HoldID      string
	HoldVersion uint64
	AuditID     string
}

func validateAuditLegalHoldAdministrationSelection(c StoreConfiguration) error {
	if c.AuditLegalHoldAdministration == nil {
		return nil
	}
	if c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil ||
		c.PasswordSignin.TOTP == nil || c.PasswordSignin.Native.Transport != password.CookieSignin {
		return identity.InvalidInputError{Field: "reference_audit_legal_hold_administration"}
	}
	return nil
}

func composeAuditLegalHoldAdministration(c StoreConfiguration, d ReferenceDependencies) (*sessionpg.AuditLegalHoldAdministrator, error) {
	selected := c.AuditLegalHoldAdministration
	if selected == nil {
		return nil, nil
	}
	ordinary, login := c.Session.Native, c.PasswordSignin.Native
	validation := ordinary.Validation
	validation.Clock = ordinary.Execution.Clock
	return sessionpg.NewAuditLegalHoldAdministrator(d.PostgreSQL, sessionpg.AuditLegalHoldAdministratorConfig{
		Source:      sessionpg.SessionServiceConfig{Repository: ordinary.Execution.Repository, Profile: login.Profile, Validation: validation},
		Coordinator: c.OTP.Coordinator, RequestKeys: selected.RequestKeys, CSRF: login.CSRFKey,
		PolicyID: "reference-audit-legal-hold", Authorities: selected.Authorities, Reasons: selected.Reasons, ReleaseKey: selected.ReleaseKey,
	})
}

// AuditLegalHold runs one selected hold command or recovers its original
// committed result. It mounts no HTTP route and prunes nothing.
func (f FeatureSet) AuditLegalHold(ctx context.Context, req AuditLegalHoldRequest) (AuditLegalHoldResult, error) {
	return f.auditLegalHold(ctx, req, nil)
}

func (f FeatureSet) auditLegalHold(ctx context.Context, req AuditLegalHoldRequest, admit func(context.Context, identity.UserID) error) (AuditLegalHoldResult, error) {
	var zero AuditLegalHoldResult
	if f.state == nil {
		return zero, identity.UnavailableError{}
	}
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return zero, err
	}
	defer done()
	owner := f.state.features.auditLegalHoldAdmin
	if owner == nil || admit != nil && f.state.features.auditLegalHoldHTTP == nil {
		return zero, identity.UnavailableError{}
	}
	if admit == nil {
		// The direct Go caller has no transport quota to admit.
		admit = func(context.Context, identity.UserID) error { return nil }
	}
	token, err := session.ParseToken(req.Bearer.Token())
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	source := session.GetRequest{TenantID: req.TenantID, Credential: credential}
	change := sessionpg.AuditLegalHoldChangeRequest{Source: source, CSRF: req.CSRF, Key: req.IdempotencyKey, HoldID: req.HoldID,
		Change: auditpg.LegalHoldChange{ExpectedVersion: req.ExpectedVersion, Scope: req.Scope, Authority: req.Authority, Reason: req.Reason, ExpiresAt: req.ExpiresAt}}
	var accepted identity.CommandResult
	switch req.Operation {
	case AuditLegalHoldCreate:
		accepted, err = owner.Create(work, change, admit)
	case AuditLegalHoldUpdate:
		accepted, err = owner.Update(work, change, admit)
	case AuditLegalHoldRelease:
		accepted, err = owner.Release(work, sessionpg.AuditLegalHoldReleaseRequest{Source: source, CSRF: req.CSRF, HoldID: req.HoldID,
			Release: auditpg.LegalHoldRelease{ExpectedVersion: req.ExpectedVersion, Authority: req.Authority, Reason: req.Reason}}, admit)
	default:
		return zero, identity.InvalidInputError{Field: "audit_legal_hold_operation"}
	}
	if err != nil {
		return zero, err
	}
	if accepted.Outcome != identity.CommitOutcomeCommitted || accepted.Feature == nil || accepted.AuditEventID == "" {
		return zero, identity.UnavailableError{}
	}
	return AuditLegalHoldResult{HoldID: accepted.Binding.RecordID, HoldVersion: accepted.Feature.AfterVersion, AuditID: accepted.AuditEventID}, nil
}
