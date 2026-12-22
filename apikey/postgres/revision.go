package postgres

import (
	"bytes"
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RetainedRevisionConfig explicitly selects one historical modern revision and
// its original exclusive migration cutoff. It supplies no stored authority;
// adopt it through this native repository before retained credential use.
type RetainedRevisionConfig struct {
	Configuration apikey.Configuration
	VerifyUntil   time.Time
}

func (s *Service) verificationConfigurationSpec() apikey.ConfigurationSpec {
	configuration := s.config().Configuration
	spec := configuration.Spec()
	if s.isRetainedRevision(configuration) {
		// State retirement cannot change the original command's authenticated
		// intent/AAD. Eligibility still comes from root selection plus the real
		// current/retained storage fences, never this historical projection.
		spec.State = apikey.ConfigurationActive
	}
	return spec
}

func (s *Service) revisionPolicy() (apikey.ConfigurationRevisionPolicy, error) {
	if s.config().RetainedRevision == nil {
		return apikey.ConfigurationRevisionPolicy{}, apikey.ErrInvalid
	}
	r := s.config().RetainedRevision
	return apikey.NewConfigurationRevisionPolicy(s.issuanceConfiguration, r.Configuration, r.VerifyUntil)
}

func (s *Service) isRetainedRevision(c apikey.Configuration) bool {
	r := s.config().RetainedRevision
	return r != nil && c.Spec().Algorithm == apikey.AlgorithmModernHMACSHA256 && c.Spec().ID == r.Configuration.Spec().ID && c.Spec().Revision == r.Configuration.Spec().Revision
}

func validateRetainedRevision(c ServiceConfig) error {
	if c.RetainedRevision == nil {
		return nil
	}
	r := c.RetainedRevision
	_, err := apikey.NewConfigurationRevisionPolicy(c.Configuration, r.Configuration, r.VerifyUntil)
	return err
}

// authorityConfiguration keeps the existing current row as the sole authority
// for both revisions. The subordinate row cannot enable a different parent.
func (s *Service) authorityConfiguration(c apikey.Configuration) apikey.Configuration {
	if s.isRetainedRevision(c) {
		return s.issuanceConfiguration
	}
	return c
}

// historicalConfiguration selects only the exact stored revision for decoding
// metadata or original effects. A bare retired configuration cannot authenticate;
// live verification separately requires the root resolver's absolute lease.
func (s *Service) historicalConfiguration(id string, revision uint64) (apikey.Configuration, error) {
	for _, c := range []apikey.Configuration{s.issuanceConfiguration, s.config().LegacyConfiguration} {
		if c.Validate() == nil && c.Spec().ID == id && c.Spec().Revision == revision {
			return c, nil
		}
	}
	if r := s.config().RetainedRevision; r != nil && r.Configuration.Spec().ID == id && r.Configuration.Spec().Revision == revision {
		return r.Configuration, nil
	}
	return apikey.Configuration{}, apikey.ErrDenied
}

func (s *Service) recordConfiguration(id string, wire []byte) (apikey.Configuration, error) {
	if s.config().RetainedRevision == nil {
		return s.selectedConfiguration(id, 0)
	}
	var record keyRecord
	if len(wire) == 0 || len(wire) > maximumRecordBytes || decodeCanonical(wire, &record) != nil || record.ConfigurationID != id {
		return apikey.Configuration{}, apikey.ErrInvalid
	}
	return s.historicalConfiguration(id, record.ConfigurationRevision)
}

type retainedRevisionAuthority struct {
	currentRevision, retainedRevision, epoch string
	currentDigest, retainedDigest            []byte
	until                                    time.Time
	enabled                                  bool
}

func (r retainedRevisionAuthority) validate(s *Service, parent uint64) error {
	selected := s.config().RetainedRevision
	if selected == nil {
		return apikey.ErrDenied
	}
	current, err := configurationDigest(s.issuanceConfiguration)
	retained, retainedErr := configurationDigest(selected.Configuration)
	epoch, epochErr := positive(r.epoch)
	if err != nil || retainedErr != nil || epochErr != nil || epoch > parent || !r.enabled ||
		r.currentRevision != strconv.FormatUint(s.issuanceConfiguration.Spec().Revision, 10) ||
		r.retainedRevision != strconv.FormatUint(selected.Configuration.Spec().Revision, 10) ||
		!bytes.Equal(r.currentDigest, current[:]) || !bytes.Equal(r.retainedDigest, retained[:]) || !r.until.Equal(selected.VerifyUntil) {
		return apikey.ErrDenied
	}
	return nil
}

const retainedRevisionQuery = `SELECT current_revision::text,current_digest,retained_revision::text,retained_digest,authority_version::text,verify_until,enabled FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`

func (s *Service) retainedAuthority(ctx context.Context, tenant identity.TenantID, parent uint64) error {
	var r retainedRevisionAuthority
	err := s.pool.Raw().QueryRow(ctx, retainedRevisionQuery, string(tenant), s.issuanceConfiguration.Spec().ID).Scan(&r.currentRevision, &r.currentDigest, &r.retainedRevision, &r.retainedDigest, &r.epoch, &r.until, &r.enabled)
	if err != nil {
		return nativeError(ctx, err)
	}
	return r.validate(s, parent)
}

func (s *Service) requireRetainedAuthority(ctx context.Context, w kernel.Work, tenant identity.TenantID, parent uint64) error {
	if !s.isRetainedRevision(s.config().Configuration) {
		return nil
	}
	if err := s.requireRetainedConfigurationAuthority(ctx, w, tenant, parent); err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !s.config().Configuration.AllowsVerificationAt(at) {
		return apikey.ErrDenied
	}
	return nil
}

// Terminal Revoke uses the same durable deployment fence, not a verification
// lease. Retiring a key must neither authenticate it nor renew its old cutoff.
func (s *Service) requireRetainedConfigurationAuthority(ctx context.Context, w kernel.Work, tenant identity.TenantID, parent uint64) error {
	var r retainedRevisionAuthority
	rows, err := w.Query(ctx, retainedRevisionQuery+` FOR SHARE`, string(tenant), s.issuanceConfiguration.Spec().ID)
	if err := scanSourceAuthorityRow(rows, err, &r.currentRevision, &r.currentDigest, &r.retainedRevision, &r.retainedDigest, &r.epoch, &r.until, &r.enabled); err != nil {
		return err
	}
	return r.validate(s, parent)
}
