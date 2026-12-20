package postgres

import (
	"context"
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

func (*CaptchaSiteSecretRotation) siteRegistration() kernel.FeatureRegistration {
	return kernel.CaptchaSiteSecretRotateRegistration()
}
func (c *CaptchaSiteSecretRotation) prepareSiteCommand(b identity.CommandBinding, epoch uint64) (identity.Command, error) {
	return c.PrepareRotation(b, epoch)
}

// CaptchaSiteSecretRotateExecutorConfig is trusted explicit composition, not a
// provider-credential-management HTTP request. The current service principal and
// original Coordinator own admission, primary epoch, command journal and Work.
type CaptchaSiteSecretRotateExecutorConfig struct {
	Pool                   *database.Pool
	Rotation               *CaptchaSiteSecretRotation
	Audit                  kernel.AuditContributor
	Lifecycle              kernel.LifecycleContributor
	Coordinator            kernel.CoordinatorConfig
	Caller                 authorization.DecisionContext
	RetentionPolicyVersion uint64
}

// CaptchaSiteSecretRotateExecutor exposes the same original command
// preparation, execution and recovery without another workflow or emitter.
type CaptchaSiteSecretRotateExecutor struct{ executor *CaptchaSiteDisableExecutor }

func NewCaptchaSiteSecretRotateExecutor(c CaptchaSiteSecretRotateExecutorConfig) (*CaptchaSiteSecretRotateExecutor, error) {
	if c.Rotation == nil || c.Rotation.site == nil {
		return nil, risk.ErrInvalidPolicy
	}
	e, err := newCaptchaSiteCommandExecutor(CaptchaSiteDisableExecutorConfig{Pool: c.Pool, Authority: c.Rotation.site, Audit: c.Audit, Lifecycle: c.Lifecycle, Coordinator: c.Coordinator, Caller: c.Caller, RetentionPolicyVersion: c.RetentionPolicyVersion}, c.Rotation)
	if err != nil {
		return nil, err
	}
	return &CaptchaSiteSecretRotateExecutor{e}, nil
}

func (e *CaptchaSiteSecretRotateExecutor) Prepare(ctx context.Context, id identity.CommandID) (identity.Command, error) {
	if e == nil || e.executor == nil {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	return e.executor.Prepare(ctx, id)
}
func (e *CaptchaSiteSecretRotateExecutor) Execute(ctx context.Context, command identity.Command) (identity.CommandResult, error) {
	if e == nil || e.executor == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	return e.executor.Execute(ctx, command)
}
func (e *CaptchaSiteSecretRotateExecutor) Recover(ctx context.Context, id identity.CommandID) (identity.CommandResult, error) {
	if e == nil || e.executor == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	return e.executor.Recover(ctx, id)
}
func (CaptchaSiteSecretRotateExecutorConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteSecretRotateExecutorConfig(redacted)")
}
func (CaptchaSiteSecretRotateExecutorConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteSecretRotateExecutorConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteSecretRotateExecutor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteSecretRotateExecutor(redacted)")
}
func (CaptchaSiteSecretRotateExecutor) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteSecretRotateExecutor) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
