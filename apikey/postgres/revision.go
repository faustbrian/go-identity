package postgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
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

// storedRecord decodes one stored key row for terminal work. With an installed
// retained revision, retained and current keys share a configuration ID and
// each row uses its exact stored revision. Without one (a tenant provisioned
// at the current revision), only the current profile applies and a retained
// row stays unreadable. It grants no verification.
func (s *Service) storedRecord(id string, wire []byte, retainedInstalled bool) (apikey.Record, apikey.Configuration, error) {
	c, err := s.selectedConfiguration(id, 0)
	if retainedInstalled {
		c, err = s.recordConfiguration(id, wire)
	}
	if err != nil {
		return apikey.Record{}, apikey.Configuration{}, identity.UnavailableError{}
	}
	r, err := decodeRecord(wire, c)
	if err != nil {
		return apikey.Record{}, apikey.Configuration{}, identity.UnavailableError{}
	}
	return r, c, nil
}

type retainedRevisionAuthority struct {
	currentRevision, retainedRevision, epoch string
	currentDigest, retainedDigest            []byte
	until                                    time.Time
	enabled                                  bool
}

func (r retainedRevisionAuthority) validate(s *Service, parent uint64) error {
	if !r.enabled {
		return apikey.ErrDenied
	}
	return r.validateInstalled(s, parent)
}

// validateInstalled binds the exact installed deployment without its enabled
// switch. Terminal writes use it so a disabled child cannot block revocation.
func (r retainedRevisionAuthority) validateInstalled(s *Service, parent uint64) error {
	selected := s.config().RetainedRevision
	if selected == nil {
		return apikey.ErrDenied
	}
	current, err := configurationDigest(s.issuanceConfiguration)
	retained, retainedErr := configurationDigest(selected.Configuration)
	epoch, epochErr := positive(r.epoch)
	if err != nil || retainedErr != nil || epochErr != nil || epoch > parent ||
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

func (s *Service) requireRetainedConfigurationAuthority(ctx context.Context, w kernel.Work, tenant identity.TenantID, parent uint64) error {
	r, err := s.lockRetainedAuthority(ctx, w, tenant)
	if err != nil {
		return err
	}
	return r.validate(s, parent)
}

// requireRetainedTerminalAuthority holds the exact installed retained row for
// a terminal or narrowing write to one of its keys, after the parent lock and
// before the key. It is not a verification lease: retiring a key must work
// after the cutoff or with the child disabled, and never renews either.
func (s *Service) requireRetainedTerminalAuthority(ctx context.Context, w kernel.Work, tenant identity.TenantID, parent uint64) error {
	r, err := s.lockRetainedAuthority(ctx, w, tenant)
	if err != nil {
		return err
	}
	return r.validateInstalled(s, parent)
}

// requireInstalledRetainedTerminalAuthority is the terminal fence for work
// that pages a whole configuration. A tenant provisioned at the current
// revision has no retained row and never gets one; it reports false so the
// caller decodes with the current profile only. A present row is held and
// bound exactly as requireRetainedTerminalAuthority does.
func (s *Service) requireInstalledRetainedTerminalAuthority(ctx context.Context, w kernel.Work, tenant identity.TenantID, parent uint64) (bool, error) {
	rows, err := w.Query(ctx, retainedRevisionQuery+` FOR SHARE`, string(tenant), s.issuanceConfiguration.Spec().ID)
	if err != nil {
		return false, err
	}
	if rows == nil {
		return false, identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	var r retainedRevisionAuthority
	if err := rows.Scan(&r.currentRevision, &r.currentDigest, &r.retainedRevision, &r.retainedDigest, &r.epoch, &r.until, &r.enabled); err != nil {
		return false, err
	}
	if rows.Next() {
		return false, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return true, r.validateInstalled(s, parent)
}

// retainedInstalledTx is requireInstalledRetainedTerminalAuthority for work in
// a plain transaction that already holds the parent configuration row: a
// tenant provisioned at the current revision reports false, and a present row
// is held and bound to the exact selected deployment without its cutoff or
// enabled switch.
func (s *Service) retainedInstalledTx(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, parent uint64) (bool, error) {
	if s.config().RetainedRevision == nil {
		return false, nil
	}
	var r retainedRevisionAuthority
	err := tx.QueryRow(ctx, retainedRevisionQuery+` FOR SHARE`, string(tenant), s.issuanceConfiguration.Spec().ID).Scan(&r.currentRevision, &r.currentDigest, &r.retainedRevision, &r.retainedDigest, &r.epoch, &r.until, &r.enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, nativeError(ctx, err)
	}
	return true, r.validateInstalled(s, parent)
}

// retainsConfiguration reports whether id names the retained configuration,
// whose rows may hold either revision and need the child fence.
func (s *Service) retainsConfiguration(id string) bool {
	r := s.config().RetainedRevision
	return r != nil && r.Configuration.Spec().ID == id
}

func (s *Service) lockRetainedAuthority(ctx context.Context, w kernel.Work, tenant identity.TenantID) (retainedRevisionAuthority, error) {
	var r retainedRevisionAuthority
	rows, err := w.Query(ctx, retainedRevisionQuery+` FOR SHARE`, string(tenant), s.issuanceConfiguration.Spec().ID)
	err = scanSourceAuthorityRow(rows, err, &r.currentRevision, &r.currentDigest, &r.retainedRevision, &r.retainedDigest, &r.epoch, &r.until, &r.enabled)
	return r, err
}
