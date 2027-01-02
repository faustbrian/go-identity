package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// CaptchaSiteAuthorityConfig selects exactly one explicitly provisioned site.
// The provider verifier remains immutable; this owner only disables its native
// issuance/use authority, once, at revision 1 -> 2. Install its separate migration
// before selection. No traffic, missing row or replay record can provision it.
// AuthorityNamespace refers to the existing authorization owner's service epoch.
type CaptchaSiteAuthorityConfig struct {
	Schema                                           string
	SiteID                                           identity.SubjectID
	TenantID                                         identity.TenantID
	Provider, Site, APIProfile, ConfigurationVersion string
	PolicyID                                         string
	PolicyVersion                                    uint64
	AuthorityNamespace                               string
	MaximumDuration                                  time.Duration
}

// CaptchaSiteAuthority is an immutable native feature participant. It borrows
// only Coordinator Work, never opens a transaction or emits an event itself.
// Zero is invalid; concurrent invocations must use separate serial-use Work.
type CaptchaSiteAuthority struct {
	config CaptchaSiteAuthorityConfig
	schema string
}

// NewCaptchaSiteAuthority validates composition without IO or registration.
func NewCaptchaSiteAuthority(c CaptchaSiteAuthorityConfig) (*CaptchaSiteAuthority, error) {
	if !validSchema(c.Schema) || !executorID(c.PolicyID) || c.PolicyVersion == 0 || !executorID(c.AuthorityNamespace) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, risk.ErrInvalidPolicy
	}
	for _, id := range []string{string(c.SiteID), string(c.TenantID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return nil, risk.ErrInvalidPolicy
		}
	}
	if c.Provider != "recaptcha" && c.Provider != "turnstile" && c.Provider != "hcaptcha" && c.Provider != "captchafox" {
		return nil, risk.ErrInvalidPolicy
	}
	if !siteText(c.Site, 512) || !siteText(c.APIProfile, 128) || !siteText(c.ConfigurationVersion, 64) {
		return nil, risk.ErrInvalidPolicy
	}
	return &CaptchaSiteAuthority{config: c, schema: pgx.Identifier{c.Schema}.Sanitize()}, nil
}

func siteText(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for _, b := range []byte(s) {
		if b < 33 || b > 126 {
			return false
		}
	}
	return true
}

// Descriptor is the exact selected native site owner, not evidence storage.
func (*CaptchaSiteAuthority) Descriptor() kernel.ContributorDescriptor {
	return kernel.CaptchaSiteDisableRegistration().Contributor
}

// FeatureOperations declares the sole disable-only transition.
func (*CaptchaSiteAuthority) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.CaptchaSiteDisableOperation()}
}

// PrepareDisable allocates the original random event identity once. The trusted
// native caller supplies the freshly read authorization-owner epoch and retains
// this exact returned command for retries; preparing again is a different intent.
// This proves no current site state, authorization decision or commitment.
func (a *CaptchaSiteAuthority) PrepareDisable(b identity.CommandBinding, actorEpoch uint64) (identity.Command, error) {
	if a == nil || actorEpoch == 0 || !a.binding(b) {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return identity.Command{}, err
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: identity.CaptchaSiteDisableOperation(), Binding: b, Fields: []identity.FeatureField{
		textField("site.provider", a.config.Provider), textField("site.site", a.config.Site), textField("site.profile", a.config.APIProfile),
		textField("site.configuration", a.config.ConfigurationVersion), uintField("site.revision", 1), uintField("site.actor-epoch", actorEpoch), textField("site.event-id", string(event)),
	}})
}

func (a *CaptchaSiteAuthority) binding(b identity.CommandBinding) bool {
	return a.bindingFor(b, identity.CaptchaSiteDisableOperation())
}

func (a *CaptchaSiteAuthority) bindingFor(b identity.CommandBinding, op identity.FeatureOperation) bool {
	if a == nil || b.ValidateFor(op) != nil || b.TenantID != a.config.TenantID || b.RecordID != string(a.config.SiteID) || b.PolicyID != a.config.PolicyID || b.PolicyVersion != a.config.PolicyVersion || b.CorrelationID != string(b.CommandID) {
		return false
	}
	_, err := identity.ParseSubjectID(string(b.ActorID))
	return err == nil
}

func (a *CaptchaSiteAuthority) decode(c identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, error) {
	s, ok := c.Feature()
	if !ok || s.Operation != identity.CaptchaSiteDisableOperation() || !a.binding(s.Binding) || len(s.Fields) != 7 {
		return s, "", 0, risk.ErrInvalidEvidenceExecution
	}
	var event identity.LifecycleEventID
	var epoch uint64
	for _, f := range s.Fields {
		switch f.Name {
		case "site.provider":
			if f.Value.Kind != identity.FeatureText || f.Value.Text != a.config.Provider {
				return s, "", 0, risk.ErrInvalidEvidenceExecution
			}
		case "site.site":
			if f.Value.Kind != identity.FeatureText || f.Value.Text != a.config.Site {
				return s, "", 0, risk.ErrInvalidEvidenceExecution
			}
		case "site.profile":
			if f.Value.Kind != identity.FeatureText || f.Value.Text != a.config.APIProfile {
				return s, "", 0, risk.ErrInvalidEvidenceExecution
			}
		case "site.configuration":
			if f.Value.Kind != identity.FeatureText || f.Value.Text != a.config.ConfigurationVersion {
				return s, "", 0, risk.ErrInvalidEvidenceExecution
			}
		case "site.revision":
			if f.Value.Kind != identity.FeatureUint64 || f.Value.Uint64 != 1 {
				return s, "", 0, risk.ErrInvalidEvidenceExecution
			}
		case "site.actor-epoch":
			if f.Value.Kind != identity.FeatureUint64 || f.Value.Uint64 == 0 {
				return s, "", 0, risk.ErrInvalidEvidenceExecution
			}
			epoch = f.Value.Uint64
		case "site.event-id":
			var err error
			event, err = identity.ParseLifecycleEventID(f.Value.Text)
			if f.Value.Kind != identity.FeatureText || err != nil || string(event) == string(s.Binding.CommandID) {
				return s, "", 0, risk.ErrInvalidEvidenceExecution
			}
		default:
			return s, "", 0, risk.ErrInvalidEvidenceExecution
		}
	}
	return s, event, epoch, nil
}

// ValidateFeatureCommand checks the exact closed site command and required
// audit/canonical lifecycle declaration before any claim or mutation.
func (a *CaptchaSiteAuthority) ValidateFeatureCommand(c identity.Command, p kernel.CommandPlan) error {
	s, event, _, err := a.decode(c)
	if err != nil || p.Feature == nil || *p.Feature != kernel.CaptchaSiteDisableRegistration() || p.SubjectType != "captcha_site" || p.Lifecycle == nil || p.Lifecycle.EventType != string(identity.LifecycleCaptchaSiteDisabledV1) || p.Lifecycle.EventIndex != 0 || p.Lifecycle.BeforeVersion != 1 || p.Lifecycle.AfterVersion != 2 || p.Lifecycle.CanonicalEventID != event || len(p.Audits) != 1 || p.Capability != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return risk.ErrInvalidEvidenceExecution
	}
	audit := p.Audits[0]
	if audit.EventType != s.Operation.OperationID || audit.SchemaVersion != 1 || !audit.Required || audit.RequiredRecordCount != 1 || audit.RetentionClass != "protected" || audit.RetentionPolicyVersion == 0 {
		return risk.ErrInvalidEvidenceExecution
	}
	return nil
}

func (a *CaptchaSiteAuthority) requireActor(ctx context.Context, w kernel.Work, b identity.CommandBinding, epoch uint64) error {
	err := authority.RequireAuthority(ctx, w, authority.AuthorityScope{TenantID: authorization.TenantID(b.TenantID), PolicyNamespace: a.config.AuthorityNamespace, SubjectID: authorization.SubjectID(b.ActorID)}, epoch, a.config.MaximumDuration)
	if errors.Is(err, authority.ErrAuthorityDenied) {
		return identity.ForbiddenError{}
	}
	return err
}

// ApplyFeature CASes the actually provisioned site while retaining original
// event/command linkage in the same Work. Required audit/outbox failure rolls it
// back. No in-memory verifier or replay-scope row is changed.
func (a *CaptchaSiteAuthority) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	s, event, epoch, err := a.decode(c)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, a, c) != nil {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	b, reg, life, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.CaptchaSiteDisableRegistration() || life.CanonicalEventID != event || life.BeforeVersion != 1 || life.AfterVersion != 2 {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	if err = a.requireActor(ctx, w, b, epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	args := a.siteArgs()
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(event))
	args = append(args, raw, eid)
	n, err := w.Exec(ctx, `UPDATE `+a.schema+`.captcha_site_authority SET enabled=false,revision=2,disabled_command_id=$7,disabled_event_id=$8 WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND revision=1`, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}, nil
}

// CheckFeatureCommit rechecks the original service epoch and durable disabled
// result after all provisional effects; it cannot re-enable or renew anything.
func (a *CaptchaSiteAuthority) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	s, event, epoch, err := a.decode(c)
	if err != nil {
		return err
	}
	b, reg, _, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.CaptchaSiteDisableRegistration() {
		return risk.ErrInvalidEvidenceExecution
	}
	if err = a.requireActor(ctx, w, b, epoch); err != nil {
		return err
	}
	return a.requireDisabled(ctx, w, b, event)
}

type siteQueryWork interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
}

func (a *CaptchaSiteAuthority) siteArgs() []any {
	raw, _ := base64.RawURLEncoding.DecodeString(string(a.config.SiteID))
	return []any{string(a.config.TenantID), raw, a.config.Provider, a.config.Site, a.config.APIProfile, a.config.ConfigurationVersion}
}
func (a *CaptchaSiteAuthority) requireDisabled(ctx context.Context, w siteQueryWork, b identity.CommandBinding, event identity.LifecycleEventID) error {
	args := a.siteArgs()
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(event))
	args = append(args, raw, eid)
	rows, err := w.Query(ctx, `SELECT revision::text FROM `+a.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND NOT enabled AND revision=2 AND disabled_command_id=$7 AND disabled_event_id=$8 FOR SHARE`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var revision string
	matched := rows.Next() && rows.Scan(&revision) == nil && revision == "2"
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	if !matched {
		return identity.ConflictError{}
	}
	return nil
}

// RecoverParticipant proves only this immutable disable effect. This profile
// retains the site row and command/event linkage permanently; no later transition
// or pruning is supported. The intact initial row proves no disable committed.
// Missing, foreign or corrupt state is unknown, never guessed rollback proof.
func (a *CaptchaSiteAuthority) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(a)
	if !revisionRecoveryScope(ctx, err, func() bool { return a.binding(b) }, reg, kernel.CaptchaSiteDisableRegistration(), life, 1) {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	rows, err := w.Query(ctx, `SELECT revision::text,enabled,disabled_command_id,disabled_event_id FROM `+a.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 FOR SHARE`, a.siteArgs()...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var revision string
	var enabled bool
	var command, event []byte
	// The site row always exists for a bound authority, so its absence is as
	// unknown as a failed read.
	if singleRecoveryRow(rows, &revision, &enabled, &command, &event) != recoveryRowOne {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(life.CanonicalEventID))
	status := captchaSiteDisableRecovery(revision, enabled, command, event, raw, eid)
	if status == kernel.RecoveryUnknown {
		return status, risk.ErrEvidenceUnavailable
	}
	return status, nil
}

// captchaSiteDisableRecovery classifies the retained site row for one disable
// command. Only the untouched first revision proves noncommit, and only the
// second revision disabled by exactly this command and event proves commit.
func captchaSiteDisableRecovery(revision string, enabled bool, command, event, original, originalEvent []byte) kernel.RecoveryStatus {
	if revision == "1" && enabled && len(command) == 0 && len(event) == 0 {
		return kernel.RecoveryNotCommitted
	}
	if revision == "2" && !enabled && len(original) != 0 && bytes.Equal(command, original) && len(originalEvent) != 0 && bytes.Equal(event, originalEvent) {
		return kernel.RecoveryCommitted
	}
	return kernel.RecoveryUnknown
}

func (a *CaptchaSiteAuthority) requireEnabled(ctx context.Context, w siteQueryWork, tenant, provider, site, profile, version string) error {
	if a == nil || tenant != string(a.config.TenantID) || provider != a.config.Provider || site != a.config.Site || profile != a.config.APIProfile || version != a.config.ConfigurationVersion {
		return identity.ConflictError{}
	}
	rows, err := w.Query(ctx, `SELECT revision::text,enabled FROM `+a.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 FOR SHARE`, a.siteArgs()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var revision string
	var enabled bool
	matched := rows.Next() && rows.Scan(&revision, &enabled) == nil && enabled && revision == "1"
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	if !matched {
		return identity.ConflictError{}
	}
	return nil
}

func (r *Repository) requireCaptchaSite(ctx context.Context, w siteQueryWork, b risk.CaptchaReplayBinding) error {
	if r.managedCaptchaVerifierPair() != nil {
		return r.requireConfiguredCaptchaSite(ctx, w, b)
	}
	if r.captchaSite == nil {
		return nil
	}
	return r.captchaSite.requireEnabled(ctx, w, b.Flow.Tenant, b.Provider, b.Site, b.APIProfile, b.ConfigurationVersion)
}

// The pre-provider read is advisory only. Every committing and current-use
// phase repeats it under a primary share lock, preventing disablement from
// racing a later mutation. No lock is held across the external provider call.
func (a *CaptchaSiteAuthority) primaryEnabled(ctx context.Context, pool *database.Pool, b risk.CaptchaReplayBinding) (bool, error) {
	if a == nil || b.Flow.Tenant != string(a.config.TenantID) || b.Provider != a.config.Provider || b.Site != a.config.Site || b.APIProfile != a.config.APIProfile || b.ConfigurationVersion != a.config.ConfigurationVersion {
		return false, nil
	}
	var revision string
	var enabled bool
	err := pool.Raw().QueryRow(ctx, `SELECT revision::text,enabled FROM `+a.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6`, a.siteArgs()...).Scan(&revision, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, identity.UnavailableError{}
	}
	return enabled && revision == "1", nil
}
