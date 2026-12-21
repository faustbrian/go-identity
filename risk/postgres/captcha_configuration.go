package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// CaptchaSiteConfigurationChangeConfig explicitly selects one reviewed old/new
// immutable verifier pair for the existing site authority. This finite profile
// changes verifier bindings only: one retained evidence key, unchanged policy,
// replay keys and provider/site/API/configuration scope. It cannot rotate keys,
// relabel a version, provision from traffic or re-enable a disabled site.
type CaptchaSiteConfigurationChangeConfig struct {
	Authority     *CaptchaSiteAuthority
	Current, Next risk.CaptchaEvidenceCustody
	EvidenceKeys  []risk.EvidenceKey
}

// CaptchaSiteConfigurationChange borrows the same original native Work. It owns
// no pool, transaction, emitter or registry. The legacy constructor selects
// revision 1 to 2; the explicit successor selects only 2 to 3. Both replace an
// actual verifier binding, and all disabled states remain terminal.
type CaptchaSiteConfigurationChange struct {
	captchaSiteVerifierPair
	successor bool
}

// The two closed active-verifier transitions share only immutable selection
// and primary read knowledge; their commands/effects/recovery remain distinct.
type captchaSiteVerifierPair struct {
	site          *CaptchaSiteAuthority
	current, next risk.CaptchaEvidenceCustody
	before, after risk.CaptchaVerifierIdentity
}

// NewCaptchaSiteConfigurationChange authenticates both projections through
// their existing custody owner. Arbitrary caller-provided digest/version fields
// are not accepted. Construction performs no IO, callbacks or registration.
func NewCaptchaSiteConfigurationChange(c CaptchaSiteConfigurationChangeConfig) (*CaptchaSiteConfigurationChange, error) {
	if c.Current.ValidateSecretConfigurationSuccessor(c.Next) != nil {
		return nil, risk.ErrInvalidPolicy
	}
	pair, err := newCaptchaSiteVerifierPair(c)
	if err != nil {
		return nil, err
	}
	return &CaptchaSiteConfigurationChange{captchaSiteVerifierPair: *pair}, nil
}

func newCaptchaSiteVerifierPair(c CaptchaSiteConfigurationChangeConfig) (*captchaSiteVerifierPair, error) {
	if c.Authority == nil || len(c.EvidenceKeys) != 1 || c.Current.ValidateConfiguration(c.Authority.config.PolicyVersion, c.EvidenceKeys) != nil || c.Next.ValidateConfiguration(c.Authority.config.PolicyVersion, c.EvidenceKeys) != nil {
		return nil, risk.ErrInvalidPolicy
	}
	oldScope, err := c.Current.ReplayKeyCustody()
	if err != nil {
		return nil, risk.ErrInvalidPolicy
	}
	nextScope, err := c.Next.ReplayKeyCustody()
	a := c.Authority.config
	if err != nil || oldScope.Provider != a.Provider || oldScope.Site != a.Site || oldScope.APIProfile != a.APIProfile || oldScope.ConfigurationVersion != a.ConfigurationVersion ||
		nextScope.Provider != oldScope.Provider || nextScope.Site != oldScope.Site || nextScope.APIProfile != oldScope.APIProfile || nextScope.ConfigurationVersion != oldScope.ConfigurationVersion || !slices.Equal(oldScope.Keys, nextScope.Keys) {
		return nil, risk.ErrInvalidPolicy
	}
	current, err := c.Current.VerifierCustody()
	if err != nil {
		return nil, err
	}
	next, err := c.Next.VerifierCustody()
	if err != nil || current.SameVerifier(next) {
		return nil, risk.ErrInvalidPolicy
	}
	before, after := current.NativeIdentities(), next.NativeIdentities()
	if len(before) != 1 || len(after) != 1 || before[0].Version != after[0].Version {
		return nil, risk.ErrInvalidPolicy
	}
	return &captchaSiteVerifierPair{site: c.Authority, current: c.Current, next: c.Next, before: before[0], after: after[0]}, nil
}

func (*CaptchaSiteConfigurationChange) Descriptor() kernel.ContributorDescriptor {
	return kernel.CaptchaSiteConfigurationChangeRegistration().Contributor
}
func (*CaptchaSiteConfigurationChange) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.CaptchaSiteConfigurationChangeOperation()}
}

// PrepareChange allocates one original random event identity once; retain the
// returned command unchanged. Actor epoch is from current trusted admission.
func (c *CaptchaSiteConfigurationChange) PrepareChange(b identity.CommandBinding, epoch uint64) (identity.Command, error) {
	if c == nil || epoch == 0 || !c.site.bindingFor(b, identity.CaptchaSiteConfigurationChangeOperation()) {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return identity.Command{}, err
	}
	return c.command(b, event, epoch)
}

func (c *CaptchaSiteConfigurationChange) command(b identity.CommandBinding, event identity.LifecycleEventID, epoch uint64) (identity.Command, error) {
	a := c.site.config
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: identity.CaptchaSiteConfigurationChangeOperation(), Binding: b, Fields: []identity.FeatureField{
		textField("site.provider", a.Provider), textField("site.site", a.Site), textField("site.profile", a.APIProfile), textField("site.configuration", a.ConfigurationVersion),
		uintField("site.revision", c.configurationRevision()), uintField("site.actor-epoch", epoch), textField("site.event-id", string(event)), uintField("site.verifier-key", uint64(c.before.Version)),
		{Name: "site.verifier-before", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: c.before.Commitment[:]}},
		{Name: "site.verifier-after", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: c.after.Commitment[:]}},
	}})
}

func (c *CaptchaSiteConfigurationChange) decode(command identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, error) {
	s, ok := command.Feature()
	if c == nil || !ok || s.Operation != identity.CaptchaSiteConfigurationChangeOperation() || !c.site.bindingFor(s.Binding, s.Operation) || len(s.Fields) != 10 {
		return s, "", 0, risk.ErrInvalidEvidenceExecution
	}
	var event identity.LifecycleEventID
	var epoch uint64
	for _, f := range s.Fields {
		if f.Name == "site.event-id" && f.Value.Kind == identity.FeatureText {
			event = identity.LifecycleEventID(f.Value.Text)
		}
		if f.Name == "site.actor-epoch" && f.Value.Kind == identity.FeatureUint64 {
			epoch = f.Value.Uint64
		}
	}
	if _, err := identity.ParseLifecycleEventID(string(event)); err != nil || string(event) == string(s.Binding.CommandID) || epoch == 0 {
		return s, "", 0, risk.ErrInvalidEvidenceExecution
	}
	expected, err := c.command(s.Binding, event, epoch)
	if err != nil {
		return s, "", 0, err
	}
	want, _ := expected.Feature()
	for i, f := range want.Fields {
		got := s.Fields[i]
		if got.Name != f.Name || got.Value.Kind != f.Value.Kind || got.Value.Text != f.Value.Text || got.Value.Uint64 != f.Value.Uint64 || !bytes.Equal(got.Value.Bytes, f.Value.Bytes) {
			return s, "", 0, risk.ErrInvalidEvidenceExecution
		}
	}
	return s, event, epoch, nil
}

func (c *CaptchaSiteConfigurationChange) ValidateFeatureCommand(command identity.Command, p kernel.CommandPlan) error {
	s, event, _, err := c.decode(command)
	before := c.configurationRevision()
	if err != nil || p.CaptchaConfigurationSuccessor != c.successor || p.Feature == nil || *p.Feature != kernel.CaptchaSiteConfigurationChangeRegistration() || p.SubjectType != "captcha_site" || p.Lifecycle == nil || p.Lifecycle.EventType != string(identity.LifecycleCaptchaConfigurationChangedV1) || p.Lifecycle.EventIndex != 0 || p.Lifecycle.BeforeVersion != before || p.Lifecycle.AfterVersion != before+1 || p.Lifecycle.CanonicalEventID != event || len(p.Audits) != 1 || p.Capability != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return risk.ErrInvalidEvidenceExecution
	}
	a := p.Audits[0]
	if a.EventType != s.Operation.OperationID || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" || a.RetentionPolicyVersion == 0 {
		return risk.ErrInvalidEvidenceExecution
	}
	return nil
}

func (c *CaptchaSiteConfigurationChange) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	s, event, epoch, err := c.decode(command)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, c, command) != nil {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	b, reg, life, err := w.FeatureScope(c)
	if err != nil || b != s.Binding || reg != kernel.CaptchaSiteConfigurationChangeRegistration() || life.BeforeVersion != c.configurationRevision() || life.AfterVersion != c.configurationRevision()+1 || life.CanonicalEventID != event {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	if err := c.site.requireActor(ctx, w, b, epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if c.successor {
		return c.applyConfigurationSuccessor(ctx, w, command, event)
	}
	args := c.site.siteArgs()
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(event))
	args = append(args, int64(c.before.Version), c.before.Commitment[:], c.after.Commitment[:], raw, eid)
	n, err := w.Exec(ctx, `UPDATE `+c.site.schema+`.captcha_site_authority SET revision=2,verifier_binding=$9,configuration_command_id=$10,configuration_event_id=$11 WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND revision=1 AND verifier_key_version=$7 AND verifier_binding=$8`, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}, nil
}

func (c *CaptchaSiteConfigurationChange) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	s, event, epoch, err := c.decode(command)
	if err != nil {
		return err
	}
	b, reg, life, err := w.FeatureScope(c)
	if err != nil || b != s.Binding || reg != kernel.CaptchaSiteConfigurationChangeRegistration() || life.CanonicalEventID != event {
		return risk.ErrInvalidEvidenceExecution
	}
	if err := c.site.requireActor(ctx, w, s.Binding, epoch); err != nil {
		return err
	}
	status, err := c.recover(ctx, w, s.Binding, event)
	if err != nil {
		return err
	}
	if status != kernel.RecoveryCommitted {
		return identity.ConflictError{}
	}
	return nil
}

// The same-primary row proves original absence or the current exact commit.
// After the selected successor, same-owner immutable effect linkage proves
// each original commit. Foreign/missing evidence is unknown, never rollback
// inference; original command/event IDs remain fenced by Coordinator.
func (c *CaptchaSiteConfigurationChange) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(c)
	if ctx == nil || err != nil || !c.site.bindingFor(b, identity.CaptchaSiteConfigurationChangeOperation()) || reg != kernel.CaptchaSiteConfigurationChangeRegistration() || life.BeforeVersion != c.configurationRevision() || life.AfterVersion != c.configurationRevision()+1 {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	return c.recover(ctx, w, b, life.CanonicalEventID)
}

func (c *CaptchaSiteConfigurationChange) recover(ctx context.Context, w siteQueryWork, b identity.CommandBinding, original identity.LifecycleEventID) (kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, `SELECT revision::text,enabled,verifier_key_version,verifier_binding,configuration_command_id,configuration_event_id FROM `+c.site.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 FOR SHARE`, c.site.siteArgs()...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var revision string
	var enabled bool
	var version *int64
	var binding, command, event []byte
	matched := rows.Next() && rows.Scan(&revision, &enabled, &version, &binding, &command, &event) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	if !matched || !enabled || version == nil || *version != int64(c.before.Version) {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	rows.Close()
	if !c.successor && revision == "1" && bytes.Equal(binding, c.before.Commitment[:]) && len(command) == 0 && len(event) == 0 {
		return kernel.RecoveryNotCommitted, nil
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(original))
	if c.successor && revision == "2" && bytes.Equal(binding, c.before.Commitment[:]) && len(command) == 16 && len(event) == 16 && !bytes.Equal(command, raw) && !bytes.Equal(command, event) {
		return kernel.RecoveryNotCommitted, nil
	}
	if revision == "3" {
		return c.recoverConfigurationEffect(ctx, w, b, original)
	}
	if !c.successor && revision == "2" && bytes.Equal(binding, c.after.Commitment[:]) && bytes.Equal(command, raw) && bytes.Equal(event, eid) && len(eid) == 16 && !bytes.Equal(event, raw) {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
}

func (c *captchaSiteVerifierPair) selectedIdentity(custody risk.CaptchaEvidenceCustody) (risk.CaptchaVerifierIdentity, error) {
	if custody.ValidateIssuerCustody(c.current) == nil {
		return c.before, nil
	}
	if custody.ValidateIssuerCustody(c.next) == nil {
		return c.after, nil
	}
	return risk.CaptchaVerifierIdentity{}, risk.ErrInvalidPolicy
}

func (r *Repository) configuredSiteArgs(b risk.CaptchaReplayBinding) ([]any, error) {
	c := r.managedCaptchaVerifierPair()
	if c == nil || c.site == nil || len(r.captcha) != 1 {
		return nil, risk.ErrInvalidPolicy
	}
	a := c.site.config
	if b.Flow.Tenant != string(a.TenantID) || b.Provider != a.Provider || b.Site != a.Site || b.APIProfile != a.APIProfile || b.ConfigurationVersion != a.ConfigurationVersion {
		return nil, identity.ConflictError{}
	}
	key, err := c.selectedIdentity(r.captcha[0])
	if err != nil {
		return nil, err
	}
	return append(c.site.siteArgs(), int64(key.Version), key.Commitment[:]), nil
}

func (r *Repository) requireConfiguredCaptchaSite(ctx context.Context, w siteQueryWork, b risk.CaptchaReplayBinding) error {
	args, err := r.configuredSiteArgs(b)
	if err != nil {
		return err
	}
	c := r.managedCaptchaVerifierPair()
	if c == nil || c.site == nil {
		return risk.ErrInvalidPolicy
	}
	rows, err := w.Query(ctx, `SELECT revision::text FROM `+c.site.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND `+r.managedCaptchaRevisionPredicate()+` AND verifier_key_version=$7 AND verifier_binding=$8 FOR SHARE`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var revision string
	matched := rows.Next() && rows.Scan(&revision) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	if !matched {
		return identity.ConflictError{}
	}
	return nil
}

func (r *Repository) primaryCaptchaSiteEnabled(ctx context.Context, pool *database.Pool, b risk.CaptchaReplayBinding) (bool, error) {
	c := r.managedCaptchaVerifierPair()
	if c == nil {
		return r.captchaSite.primaryEnabled(ctx, pool, b)
	}
	args, err := r.configuredSiteArgs(b)
	if err != nil {
		return false, nil
	}
	var revision string
	err = pool.Raw().QueryRow(ctx, `SELECT revision::text FROM `+c.site.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND `+r.managedCaptchaRevisionPredicate()+` AND verifier_key_version=$7 AND verifier_binding=$8`, args...).Scan(&revision)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, identity.UnavailableError{}
	}
	return true, nil
}

func (r *Repository) managedCaptchaRevisionPredicate() string {
	if r.captchaConfiguration != nil && r.captchaConfiguration.successor {
		return "revision IN(2,3)"
	}
	return "revision IN(1,2)"
}

func (CaptchaSiteConfigurationChangeConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteConfigurationChangeConfig(redacted)")
}
func (CaptchaSiteConfigurationChangeConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteConfigurationChangeConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteConfigurationChange) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteConfigurationChange(redacted)")
}
func (CaptchaSiteConfigurationChange) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteConfigurationChange) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
