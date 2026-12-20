package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// CaptchaSiteSecretRotationConfig explicitly selects one reviewed old/new
// immutable provider-credential pair for the existing site authority. This
// finite profile changes only the selected closed provider secret, retaining
// policy, evidence/replay keys and provider/site/API/configuration scope. It cannot
// rotate replay keys, relabel a version, provision credentials at the provider
// or re-enable a disabled site.
type CaptchaSiteSecretRotationConfig struct {
	Authority     *CaptchaSiteAuthority
	Current, Next risk.CaptchaEvidenceCustody
	EvidenceKeys  []risk.EvidenceKey
}

// CaptchaSiteSecretRotation borrows the same original native Work. It owns
// no pool, transaction, emitter or registry. Revision1 active→revision2 active
// atomically selects the next actual credential; disabled states stay terminal.
type CaptchaSiteSecretRotation struct {
	captchaSiteVerifierPair
}

// NewCaptchaSiteSecretRotation authenticates both projections through
// their existing custody owner. Arbitrary caller-provided digest/version fields
// are not accepted. Construction performs no IO, callbacks or registration.
func NewCaptchaSiteSecretRotation(c CaptchaSiteSecretRotationConfig) (*CaptchaSiteSecretRotation, error) {
	if c.Current.ValidateProviderSecretRotation(c.Next) != nil {
		return nil, risk.ErrInvalidPolicy
	}
	pair, err := newCaptchaSiteVerifierPair(CaptchaSiteConfigurationChangeConfig{Authority: c.Authority, Current: c.Current, Next: c.Next, EvidenceKeys: c.EvidenceKeys})
	if err != nil {
		return nil, err
	}
	return &CaptchaSiteSecretRotation{captchaSiteVerifierPair: *pair}, nil
}

func (*CaptchaSiteSecretRotation) Descriptor() kernel.ContributorDescriptor {
	return kernel.CaptchaSiteSecretRotateRegistration().Contributor
}
func (*CaptchaSiteSecretRotation) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.CaptchaSiteSecretRotateOperation()}
}

// PrepareRotation allocates one original random event identity once; retain the
// returned command unchanged. Actor epoch is from current trusted admission.
func (c *CaptchaSiteSecretRotation) PrepareRotation(b identity.CommandBinding, epoch uint64) (identity.Command, error) {
	if c == nil || epoch == 0 || !c.site.bindingFor(b, identity.CaptchaSiteSecretRotateOperation()) {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return identity.Command{}, err
	}
	return c.command(b, event, epoch)
}

func (c *CaptchaSiteSecretRotation) command(b identity.CommandBinding, event identity.LifecycleEventID, epoch uint64) (identity.Command, error) {
	a := c.site.config
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: identity.CaptchaSiteSecretRotateOperation(), Binding: b, Fields: []identity.FeatureField{
		textField("site.provider", a.Provider), textField("site.site", a.Site), textField("site.profile", a.APIProfile), textField("site.configuration", a.ConfigurationVersion),
		uintField("site.revision", 1), uintField("site.actor-epoch", epoch), textField("site.event-id", string(event)), uintField("site.verifier-key", uint64(c.before.Version)),
		{Name: "site.verifier-before", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: c.before.Commitment[:]}},
		{Name: "site.verifier-after", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: c.after.Commitment[:]}},
	}})
}

func (c *CaptchaSiteSecretRotation) decode(command identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, error) {
	s, ok := command.Feature()
	if c == nil || !ok || s.Operation != identity.CaptchaSiteSecretRotateOperation() || !c.site.bindingFor(s.Binding, s.Operation) || len(s.Fields) != 10 {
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

func (c *CaptchaSiteSecretRotation) ValidateFeatureCommand(command identity.Command, p kernel.CommandPlan) error {
	s, event, _, err := c.decode(command)
	if err != nil || p.Feature == nil || *p.Feature != kernel.CaptchaSiteSecretRotateRegistration() || p.SubjectType != "captcha_site" || p.Lifecycle == nil || p.Lifecycle.EventType != string(identity.LifecycleCaptchaSecretRotatedV1) || p.Lifecycle.EventIndex != 0 || p.Lifecycle.BeforeVersion != 1 || p.Lifecycle.AfterVersion != 2 || p.Lifecycle.CanonicalEventID != event || len(p.Audits) != 1 || p.Capability != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return risk.ErrInvalidEvidenceExecution
	}
	a := p.Audits[0]
	if a.EventType != s.Operation.OperationID || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" || a.RetentionPolicyVersion == 0 {
		return risk.ErrInvalidEvidenceExecution
	}
	return nil
}

func (c *CaptchaSiteSecretRotation) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	s, event, epoch, err := c.decode(command)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, c, command) != nil {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	b, reg, life, err := w.FeatureScope(c)
	if err != nil || b != s.Binding || reg != kernel.CaptchaSiteSecretRotateRegistration() || life.BeforeVersion != 1 || life.AfterVersion != 2 || life.CanonicalEventID != event {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	if err := c.site.requireActor(ctx, w, b, epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	args := c.site.siteArgs()
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(event))
	args = append(args, int64(c.before.Version), c.before.Commitment[:], c.after.Commitment[:], raw, eid)
	n, err := w.Exec(ctx, `UPDATE `+c.site.schema+`.captcha_site_authority SET revision=2,verifier_binding=$9,secret_rotation_command_id=$10,secret_rotation_event_id=$11 WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND revision=1 AND verifier_key_version=$7 AND verifier_binding=$8`, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}, nil
}

func (c *CaptchaSiteSecretRotation) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	s, event, epoch, err := c.decode(command)
	if err != nil {
		return err
	}
	b, reg, life, err := w.FeatureScope(c)
	if err != nil || b != s.Binding || reg != kernel.CaptchaSiteSecretRotateRegistration() || life.CanonicalEventID != event {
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

// The same-primary retained row proves exact commit or intact original absence.
// This finite profile permits no later rewrite/pruning; foreign/missing state
// is unknown, never rollback inference. Original command/event IDs remain fenced.
func (c *CaptchaSiteSecretRotation) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(c)
	if ctx == nil || err != nil || !c.site.bindingFor(b, identity.CaptchaSiteSecretRotateOperation()) || reg != kernel.CaptchaSiteSecretRotateRegistration() || life.BeforeVersion != 1 || life.AfterVersion != 2 {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	return c.recover(ctx, w, b, life.CanonicalEventID)
}

func (c *CaptchaSiteSecretRotation) recover(ctx context.Context, w siteQueryWork, b identity.CommandBinding, original identity.LifecycleEventID) (kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, `SELECT revision::text,enabled,verifier_key_version,verifier_binding,secret_rotation_command_id,secret_rotation_event_id FROM `+c.site.schema+`.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 FOR SHARE`, c.site.siteArgs()...)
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
	if revision == "1" && bytes.Equal(binding, c.before.Commitment[:]) && len(command) == 0 && len(event) == 0 {
		return kernel.RecoveryNotCommitted, nil
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(original))
	if revision == "2" && bytes.Equal(binding, c.after.Commitment[:]) && bytes.Equal(command, raw) && bytes.Equal(event, eid) && len(eid) == 16 && !bytes.Equal(event, raw) {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
}

func (r *Repository) managedCaptchaVerifierPair() *captchaSiteVerifierPair {
	if r.captchaSecretRotation != nil {
		return &r.captchaSecretRotation.captchaSiteVerifierPair
	}
	if r.captchaConfiguration != nil {
		return &r.captchaConfiguration.captchaSiteVerifierPair
	}
	return nil
}
func (CaptchaSiteSecretRotationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteSecretRotationConfig(redacted)")
}
func (CaptchaSiteSecretRotationConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteSecretRotationConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteSecretRotation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteSecretRotation(redacted)")
}
func (CaptchaSiteSecretRotation) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteSecretRotation) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
