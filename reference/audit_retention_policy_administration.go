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

// AuditRetentionPolicyAdministrationConfiguration selects the direct Go
// operator. RequestKeys must select a dedicated, current deployment policy
// for the exact operation, native admission and receipt recovery.
type AuditRetentionPolicyAdministrationConfiguration struct {
	RequestKeys kernel.RequestKeyConfig
	Reasons     []string
}

func (AuditRetentionPolicyAdministrationConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditRetentionPolicyAdministrationConfiguration(redacted)"))
}

func (AuditRetentionPolicyAdministrationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditRetentionPolicyUpdateRequest carries the original password/TOTP cookie
// and CSRF, the exact proposal, and the scoped idempotency key.
type AuditRetentionPolicyUpdateRequest struct {
	TenantID              identity.TenantID
	Bearer                authentication.BearerCredential
	CSRF                  session.CSRFToken
	IdempotencyKey        identity.IdempotencyKey
	ExpectedPolicyVersion uint64
	StandardDuration      time.Duration
	ProtectedDuration     time.Duration
	Reason                string
	EffectiveBoundary     time.Time
}

func (AuditRetentionPolicyUpdateRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditRetentionPolicyUpdateRequest(redacted)"))
}

func (AuditRetentionPolicyUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditRetentionPolicyUpdateResult identifies the accepted revision and its
// protected audit; it is not proof the revision is already active.
type AuditRetentionPolicyUpdateResult struct {
	PolicyVersion uint64
	AuditID       string
}

func validateAuditRetentionPolicyAdministrationSelection(c StoreConfiguration) error {
	if c.AuditRetentionPolicyAdministration == nil {
		return nil
	}
	if c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil ||
		c.PasswordSignin.TOTP == nil || c.PasswordSignin.Native.Transport != password.CookieSignin {
		return identity.InvalidInputError{Field: "reference_audit_retention_policy_administration"}
	}
	return nil
}

func composeAuditRetentionPolicyAdministration(c StoreConfiguration, d ReferenceDependencies) (*sessionpg.AuditRetentionPolicyAdministrator, error) {
	selected := c.AuditRetentionPolicyAdministration
	if selected == nil {
		return nil, nil
	}
	ordinary, login := c.Session.Native, c.PasswordSignin.Native
	validation := ordinary.Validation
	validation.Clock = ordinary.Execution.Clock
	return sessionpg.NewAuditRetentionPolicyAdministrator(d.PostgreSQL, sessionpg.AuditRetentionPolicyAdministratorConfig{
		Source:      sessionpg.SessionServiceConfig{Repository: ordinary.Execution.Repository, Profile: login.Profile, Validation: validation},
		Coordinator: c.OTP.Coordinator, RequestKeys: selected.RequestKeys, CSRF: login.CSRFKey,
		PolicyID: "reference-audit-retention-policy", Reasons: selected.Reasons,
	})
}

// AuditRetentionPolicyUpdate accepts an explicitly selected online policy
// proposal or recovers its original committed result. It never grants HTTP
// access, initializes missing policy or authorizes retention pruning.
func (f FeatureSet) AuditRetentionPolicyUpdate(ctx context.Context, req AuditRetentionPolicyUpdateRequest) (AuditRetentionPolicyUpdateResult, error) {
	return f.auditRetentionPolicyUpdate(ctx, req, nil)
}

func (f FeatureSet) auditRetentionPolicyUpdate(ctx context.Context, req AuditRetentionPolicyUpdateRequest, admit func(context.Context, identity.UserID) error) (AuditRetentionPolicyUpdateResult, error) {
	var zero AuditRetentionPolicyUpdateResult
	if f.state == nil {
		return zero, identity.UnavailableError{}
	}
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return zero, err
	}
	defer done()
	owner := f.state.features.auditRetentionPolicyAdmin
	if owner == nil || admit != nil && f.state.features.auditPolicyHTTP == nil {
		return zero, identity.UnavailableError{}
	}
	token, err := session.ParseToken(req.Bearer.Token())
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	native := sessionpg.AuditRetentionPolicyUpdateRequest{
		Source: session.GetRequest{TenantID: req.TenantID, Credential: credential}, CSRF: req.CSRF, Key: req.IdempotencyKey,
		Proposal: auditpg.RetentionPolicyUpdate{ExpectedVersion: req.ExpectedPolicyVersion, Standard: req.StandardDuration,
			Protected: req.ProtectedDuration, Reason: req.Reason, EffectiveBoundary: req.EffectiveBoundary},
	}
	var accepted identity.CommandResult
	if admit == nil {
		accepted, err = owner.Update(work, native)
	} else {
		accepted, err = owner.UpdateWithAdmission(work, native, admit)
	}
	if err != nil {
		return zero, err
	}
	if accepted.Outcome != identity.CommitOutcomeCommitted || accepted.Feature == nil || accepted.AuditEventID == "" {
		return zero, identity.UnavailableError{}
	}
	return AuditRetentionPolicyUpdateResult{PolicyVersion: accepted.Feature.AfterVersion, AuditID: accepted.AuditEventID}, nil
}
