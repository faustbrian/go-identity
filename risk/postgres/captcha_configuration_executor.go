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

// The closed site commands reuse the original admission/receipt/recovery owner.
// Neither command can select an operation or event schema from request input.
type captchaSiteCommandAuthority interface {
	kernel.Contributor
	siteRegistration() kernel.FeatureRegistration
	prepareSiteCommand(identity.CommandBinding, uint64) (identity.Command, error)
	decode(identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, error)
}

func (*CaptchaSiteAuthority) siteRegistration() kernel.FeatureRegistration {
	return kernel.CaptchaSiteDisableRegistration()
}
func (a *CaptchaSiteAuthority) prepareSiteCommand(b identity.CommandBinding, epoch uint64) (identity.Command, error) {
	return a.PrepareDisable(b, epoch)
}
func (*CaptchaSiteConfigurationChange) siteRegistration() kernel.FeatureRegistration {
	return kernel.CaptchaSiteConfigurationChangeRegistration()
}
func (c *CaptchaSiteConfigurationChange) prepareSiteCommand(b identity.CommandBinding, epoch uint64) (identity.Command, error) {
	return c.PrepareChange(b, epoch)
}

func siteCommandEvent(reg kernel.FeatureRegistration) string {
	if reg == kernel.CaptchaSiteSecretRotateRegistration() {
		return string(identity.LifecycleCaptchaSecretRotatedV1)
	}
	if reg == kernel.CaptchaSiteConfigurationChangeRegistration() {
		return string(identity.LifecycleCaptchaConfigurationChangedV1)
	}
	return string(identity.LifecycleCaptchaSiteDisabledV1)
}
func siteCommandLifecycleSupported(reg kernel.FeatureRegistration, lifecycle kernel.LifecycleContributor) bool {
	if reg == kernel.CaptchaSiteSecretRotateRegistration() {
		c, ok := lifecycle.(kernel.CanonicalCaptchaSecretLifecycleContributor)
		return ok && c.CanonicalCaptchaSecretLifecycleSchema() == identity.LifecycleCaptchaSecretRotatedV1
	}
	if reg == kernel.CaptchaSiteConfigurationChangeRegistration() {
		c, ok := lifecycle.(kernel.CanonicalCaptchaConfigurationLifecycleContributor)
		return ok && c.CanonicalCaptchaConfigurationLifecycleSchema() == identity.LifecycleCaptchaConfigurationChangedV1
	}
	c, ok := lifecycle.(kernel.CanonicalCaptchaSiteLifecycleContributor)
	return ok && c.CanonicalCaptchaSiteLifecycleSchema() == identity.LifecycleCaptchaSiteDisabledV1
}

// CaptchaSiteConfigurationChangeExecutorConfig is trusted explicit composition,
// not a configuration-management HTTP request. The current service principal and
// original Coordinator own admission, primary epoch, command journal and Work.
type CaptchaSiteConfigurationChangeExecutorConfig struct {
	Pool                   *database.Pool
	Change                 *CaptchaSiteConfigurationChange
	Audit                  kernel.AuditContributor
	Lifecycle              kernel.LifecycleContributor
	Coordinator            kernel.CoordinatorConfig
	Caller                 authorization.DecisionContext
	RetentionPolicyVersion uint64
}

// CaptchaSiteConfigurationChangeExecutor exposes the same original command
// preparation, execution and recovery without another workflow or emitter.
type CaptchaSiteConfigurationChangeExecutor struct{ executor *CaptchaSiteDisableExecutor }

func NewCaptchaSiteConfigurationChangeExecutor(c CaptchaSiteConfigurationChangeExecutorConfig) (*CaptchaSiteConfigurationChangeExecutor, error) {
	if c.Change == nil || c.Change.site == nil {
		return nil, risk.ErrInvalidPolicy
	}
	e, err := newCaptchaSiteCommandExecutor(CaptchaSiteDisableExecutorConfig{Pool: c.Pool, Authority: c.Change.site, Audit: c.Audit, Lifecycle: c.Lifecycle, Coordinator: c.Coordinator, Caller: c.Caller, RetentionPolicyVersion: c.RetentionPolicyVersion}, c.Change)
	if err != nil {
		return nil, err
	}
	return &CaptchaSiteConfigurationChangeExecutor{e}, nil
}

func (e *CaptchaSiteConfigurationChangeExecutor) Prepare(ctx context.Context, id identity.CommandID) (identity.Command, error) {
	if e == nil || e.executor == nil {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	return e.executor.Prepare(ctx, id)
}
func (e *CaptchaSiteConfigurationChangeExecutor) Execute(ctx context.Context, command identity.Command) (identity.CommandResult, error) {
	if e == nil || e.executor == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	return e.executor.Execute(ctx, command)
}
func (e *CaptchaSiteConfigurationChangeExecutor) Recover(ctx context.Context, id identity.CommandID) (identity.CommandResult, error) {
	if e == nil || e.executor == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	return e.executor.Recover(ctx, id)
}
func (CaptchaSiteConfigurationChangeExecutorConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteConfigurationChangeExecutorConfig(redacted)")
}
func (CaptchaSiteConfigurationChangeExecutorConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteConfigurationChangeExecutorConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteConfigurationChangeExecutor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteConfigurationChangeExecutor(redacted)")
}
func (CaptchaSiteConfigurationChangeExecutor) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteConfigurationChangeExecutor) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
