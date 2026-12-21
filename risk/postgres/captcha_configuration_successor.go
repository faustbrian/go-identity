package postgres

import (
	"bytes"
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// NewCaptchaSiteConfigurationSuccessor explicitly selects only a configuration
// revision two to three transition. It uses the existing authenticated verifier
// pair validation and cannot rotate credentials, change site/replay/key scope,
// provision genesis or enable a disabled site. Construction performs no IO.
// Install the successor schema and upgrade recovery readers before selection.
func NewCaptchaSiteConfigurationSuccessor(config CaptchaSiteConfigurationChangeConfig) (*CaptchaSiteConfigurationChange, error) {
	change, err := NewCaptchaSiteConfigurationChange(config)
	if err != nil {
		return nil, err
	}
	change.successor = true
	return change, nil
}

func (c *CaptchaSiteConfigurationChange) configurationRevision() uint64 {
	if c != nil && c.successor {
		return 2
	}
	return 1
}

func (c *CaptchaSiteConfigurationChange) applyConfigurationSuccessor(ctx context.Context, w kernel.Work, command identity.Command, event identity.LifecycleEventID) (identity.FeatureReceipt, error) {
	spec, _ := command.Feature()
	raw, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(event))
	args := append(c.site.siteArgs(), int64(c.before.Version), c.before.Commitment[:])
	rows, err := w.Query(ctx, `SELECT configuration_command_id,configuration_event_id FROM `+c.site.schema+captchaConfigurationSuccessorLockSQL, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	var priorCommand, priorEvent []byte
	matched := rows.Next() && rows.Scan(&priorCommand, &priorEvent) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	rows.Close()
	if !matched || len(priorCommand) != 16 || len(priorEvent) != 16 || bytes.Equal(priorCommand, priorEvent) || bytes.Equal(priorCommand, raw) || bytes.Equal(priorEvent, eid) {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}

	// Retain the actual predecessor row and this original command together.
	// The bounded schema and CAS trigger require both immutable links; Work
	// rollback removes both if CAS, audit, lifecycle or final commit fails.
	effects := append(c.site.siteArgs()[:2], priorCommand, priorEvent, int64(c.before.Version), c.before.Commitment[:], raw, eid, int64(c.after.Version), c.after.Commitment[:])
	n, err := w.Exec(ctx, `INSERT INTO `+c.site.schema+captchaConfigurationSuccessorEffectsSQL, effects...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 2 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	args = append(args, c.after.Commitment[:], raw, eid)
	n, err = w.Exec(ctx, `UPDATE `+c.site.schema+captchaConfigurationSuccessorCASSQL, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}, nil
}

const captchaConfigurationSuccessorLockSQL = `.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND revision=2 AND verifier_key_version=$7 AND verifier_binding=$8 FOR UPDATE`
const captchaConfigurationSuccessorEffectsSQL = `.captcha_configuration_effects(tenant_id,site_id,command_id,event_id,after_revision,verifier_key_version,verifier_binding) VALUES($1,$2,$3,$4,2,$5,$6),($1,$2,$7,$8,3,$9,$10)`
const captchaConfigurationSuccessorCASSQL = `.captcha_site_authority SET revision=3,verifier_binding=$9,configuration_command_id=$10,configuration_event_id=$11 WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND revision=2 AND verifier_key_version=$7 AND verifier_binding=$8`
