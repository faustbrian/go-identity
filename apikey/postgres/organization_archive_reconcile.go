package postgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// maximumArchiveBatches bounds one drain: 65536 batches of up to 8 keys.
const maximumArchiveBatches = 1 << 16

// RevokeOrganization drains the archive revoker for one organization at its
// current credential epoch. It resumes from the stored checkpoint, runs
// batches until complete and returns the keys it revoked. A completed epoch
// returns at once, so repeating the call is cheap and safe; a concurrent
// drainer's progress is re-read, never overwritten.
func (s *OrganizationArchiveRevoker) RevokeOrganization(ctx context.Context, tenant identity.TenantID, org apikey.OrganizationID) (uint64, error) {
	if s == nil || ctx == nil || tenant != s.config.TenantID || !scope(string(org)) {
		return 0, apikey.ErrInvalid
	}
	var revoked uint64
	for range maximumArchiveBatches {
		version, complete, err := s.checkpoint(ctx, tenant, org)
		if err != nil || complete {
			return revoked, err
		}
		id, err := identity.NewCommandID()
		if err != nil {
			return revoked, err
		}
		out, err := s.RevokeArchivedKeys(ctx, OrganizationArchiveRevocation{CommandID: id, TenantID: tenant, OrganizationID: org, ExpectedCheckpointVersion: version})
		revoked += out.Revoked
		if errors.As(err, &identity.ConflictError{}) {
			continue
		}
		if err != nil {
			return revoked, err
		}
		if out.State == OrganizationArchiveComplete {
			return revoked, nil
		}
	}
	return revoked, identity.UnavailableError{}
}

// checkpoint reads this organization's progress at its current credential
// epoch: the next expected checkpoint version and whether it is complete.
func (s *OrganizationArchiveRevoker) checkpoint(ctx context.Context, tenant identity.TenantID, org apikey.OrganizationID) (uint64, bool, error) {
	epoch, err := s.epochs.ObserveCredentialEpoch(ctx, tenant, organization.ID(org))
	if err != nil {
		return 0, false, apikey.ErrDenied
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	var wire []byte
	err = s.primary.pool.Raw().QueryRow(call, `SELECT state FROM identity_api_keys.organization_archive_checkpoints WHERE tenant_id=$1 AND organization_id=$2 AND credential_version=$3::numeric`, string(tenant), string(org), decimal(epoch.CredentialVersion)).Scan(&wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, nativeError(call, err)
	}
	core, err := decodeOrganizationArchiveCore(wire)
	if err != nil || core.CredentialVersion != epoch.CredentialVersion {
		return 0, false, identity.UnavailableError{}
	}
	return core.Version, core.Complete, nil
}

// OrganizationRetired is the best-effort lifecycle observer for a committed
// organization archive (go-organization ServiceConfig.LifecycleObservers). It
// drains this tenant's revoker for the organization; a skipped or failed call
// is finished by ReconcileOrganizationArchives.
func (s *OrganizationArchiveRevoker) OrganizationRetired(ctx context.Context, tenant identity.TenantID, org organization.ID) error {
	if s == nil || tenant != s.config.TenantID {
		return nil
	}
	_, err := s.RevokeOrganization(ctx, tenant, apikey.OrganizationID(org))
	return err
}

// ReconcileOrganizationArchives is the recovery sweep. It pages, after the
// given organization ID, up to limit organizations that own keys in this
// tenant and drains each, returning the cursor for the next page (empty when
// done) and the keys revoked. On error the cursor names the last organization
// finished, so a retry resumes at the failed one. Organizations with nothing to retire cost one
// epoch read and one checkpoint read. Run it after a crash, and periodically.
func (s *OrganizationArchiveRevoker) ReconcileOrganizationArchives(ctx context.Context, after apikey.OrganizationID, limit int) (apikey.OrganizationID, uint64, error) {
	if s == nil || ctx == nil || limit < 1 || limit > 256 || after != "" && !scope(string(after)) {
		return "", 0, apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	rows, err := s.primary.pool.Raw().Query(call, `SELECT DISTINCT organization_id FROM identity_api_keys.keys WHERE tenant_id=$1 AND organization_id IS NOT NULL AND organization_id>$2 ORDER BY organization_id LIMIT $3`, string(s.config.TenantID), string(after), limit)
	if err != nil {
		cancel()
		return "", 0, nativeError(call, err)
	}
	var organizations []apikey.OrganizationID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			cancel()
			return "", 0, nativeError(call, err)
		}
		organizations = append(organizations, apikey.OrganizationID(id))
	}
	readErr := rows.Err()
	rows.Close()
	cancel()
	if readErr != nil {
		return "", 0, nativeError(ctx, readErr)
	}
	var revoked uint64
	done := after
	for _, org := range organizations {
		n, err := s.RevokeOrganization(ctx, s.config.TenantID, org)
		revoked += n
		if err != nil {
			// Resume at this organization: the cursor excludes only those done.
			return done, revoked, err
		}
		done = org
	}
	if len(organizations) < limit {
		return "", revoked, nil
	}
	return organizations[len(organizations)-1], revoked, nil
}
