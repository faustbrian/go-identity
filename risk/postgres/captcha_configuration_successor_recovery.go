package postgres

import (
	"bytes"
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// Current revision three cannot prove the original one-to-two result by itself.
// Read the same participant's immutable effect linkage; Coordinator remains
// owner of original command intent, fingerprint, outcome and current authority.
func (c *CaptchaSiteConfigurationChange) recoverConfigurationEffect(ctx context.Context, w siteQueryWork, b identity.CommandBinding, original identity.LifecycleEventID) (kernel.RecoveryStatus, error) {
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(original))
	args := append(c.site.siteArgs()[:2], raw)
	rows, err := w.Query(ctx, `SELECT after_revision,verifier_key_version,verifier_binding,event_id FROM `+c.site.schema+`.captcha_configuration_effects WHERE tenant_id=$1 AND site_id=$2 AND command_id=$3 FOR SHARE`, args...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var revision int16
	var version int64
	var binding, event []byte
	matched := rows.Next() && rows.Scan(&revision, &version, &binding, &event) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	if matched && uint64(revision) == c.configurationRevision()+1 && version == int64(c.after.Version) && bytes.Equal(binding, c.after.Commitment[:]) && len(eid) == 16 && bytes.Equal(event, eid) && !bytes.Equal(event, raw) {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
}
