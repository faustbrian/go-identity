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

// maximumArchiveConflicts bounds consecutive checkpoint conflicts in one
// drain. Each conflict re-reads the checkpoint; persistent contention returns
// the conflict instead of spinning.
const maximumArchiveConflicts = 4

// RevokeOrganization drains the archive revoker for one organization at its
// current credential epoch. It resumes from the stored checkpoint, runs
// batches until complete and returns the keys it revoked. A completed epoch
// returns at once, so repeating the call is cheap and safe; a concurrent
// drainer's progress is re-read, never overwritten, and more than
// maximumArchiveConflicts conflicts in a row return identity.ConflictError.
// An organization whose credential epoch never advanced (version 1) cannot
// hold stale keys and returns without a batch, event or audit; an
// organization row that no longer exists has no keys and returns without one
// too. Each batch is bounded by MaximumDuration; the drain as a whole is
// bounded only by ctx.
func (s *OrganizationArchiveRevoker) RevokeOrganization(ctx context.Context, tenant identity.TenantID, org apikey.OrganizationID) (uint64, error) {
	if s == nil || ctx == nil || tenant != s.config.TenantID || !scope(string(org)) {
		return 0, apikey.ErrInvalid
	}
	var revoked uint64
	conflicts := 0
	for range maximumArchiveBatches {
		version, complete, err := s.checkpoint(ctx, tenant, org)
		if errors.Is(err, errOrganizationArchiveNothing) {
			return revoked, nil
		}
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
			if conflicts++; conflicts > maximumArchiveConflicts {
				return revoked, err
			}
			continue
		}
		conflicts = 0
		if err != nil {
			return revoked, err
		}
		if out.State == OrganizationArchiveComplete {
			return revoked, nil
		}
	}
	return revoked, identity.UnavailableError{}
}

// errOrganizationArchiveNothing marks an organization with nothing to retire:
// its row is gone or its credential epoch never advanced.
var errOrganizationArchiveNothing = errors.New("apikey/postgres: organization has no archived keys")

// checkpoint reads this organization's progress at its current credential
// epoch: the next expected checkpoint version and whether it is complete.
func (s *OrganizationArchiveRevoker) checkpoint(ctx context.Context, tenant identity.TenantID, org apikey.OrganizationID) (uint64, bool, error) {
	epoch, err := s.epochs.ObserveCredentialEpoch(ctx, tenant, organization.ID(org))
	if errors.Is(err, organization.ErrForbidden) {
		return 0, false, errOrganizationArchiveNothing
	}
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		return 0, false, identity.UnavailableError{}
	}
	if epoch.CredentialVersion == 1 {
		return 0, false, errOrganizationArchiveNothing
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

// OrganizationArchiveFailure is one organization a sweep page could not
// finish. Retry it with RevokeOrganization; the sweep cursor moved past it.
type OrganizationArchiveFailure struct {
	OrganizationID apikey.OrganizationID
	Err            error
}

// OrganizationArchiveSweep is one page of ReconcileOrganizationArchives.
// Next is the cursor for the following page, empty when the sweep is done.
type OrganizationArchiveSweep struct {
	Next    apikey.OrganizationID
	Revoked uint64
	Failed  []OrganizationArchiveFailure
}

// ReconcileOrganizationArchives is the recovery sweep. It pages, after the
// given organization ID, up to limit organizations that own keys in this
// tenant and drains each with RevokeOrganization. A failing organization never
// stops the page: it is listed in Failed for a separate retry, the cursor
// still moves past the page, and the error joins every failure. Organizations
// whose epoch never advanced or whose checkpoint is complete cost one epoch
// read, plus one checkpoint read for the latter, and write nothing. An
// organization archived and then restored still has an advanced epoch: its
// first pass at that epoch commits one batch, possibly empty, with its event
// and audit, and later passes find it complete. Each query and batch is
// bounded by MaximumDuration; the page as a whole only by ctx. Once ctx ends,
// the page stops with Next at the last organization fully finished, never past
// one whose drive ctx interrupted, so the next call resumes there.
//
// Pass each Next back until it is empty; the following sweep restarts from "".
// Retry the Failed organizations directly with RevokeOrganization (a later
// sweep also revisits them). Run it after a crash, and periodically. It
// requires OrganizationMetadataMigrationSource's index.
func (s *OrganizationArchiveRevoker) ReconcileOrganizationArchives(ctx context.Context, after apikey.OrganizationID, limit int) (OrganizationArchiveSweep, error) {
	if s == nil || ctx == nil || limit < 1 || limit > 256 || after != "" && !scope(string(after)) {
		return OrganizationArchiveSweep{}, apikey.ErrInvalid
	}
	organizations, err := s.archivePage(ctx, after, limit)
	if err != nil {
		return OrganizationArchiveSweep{}, err
	}
	var sweep OrganizationArchiveSweep
	var failures []error
	done := after
	for _, org := range organizations {
		if err := ctx.Err(); err != nil {
			sweep.Next = done
			return sweep, errors.Join(append(failures, err)...)
		}
		n, err := s.RevokeOrganization(ctx, s.config.TenantID, org)
		sweep.Revoked += n
		// A drive cut short by ctx is unfinished, not failed: Next stays
		// before this organization so the next page resumes at it.
		if ctxErr := ctx.Err(); ctxErr != nil {
			sweep.Next = done
			return sweep, errors.Join(append(failures, ctxErr)...)
		}
		if err != nil {
			sweep.Failed = append(sweep.Failed, OrganizationArchiveFailure{OrganizationID: org, Err: err})
			failures = append(failures, err)
		}
		done = org
	}
	if len(organizations) == limit {
		sweep.Next = organizations[len(organizations)-1]
	}
	return sweep, errors.Join(failures...)
}

// archivePage reads the next page of key-owning organization IDs in this
// tenant. The organization metadata index serves it as an index-only walk.
func (s *OrganizationArchiveRevoker) archivePage(ctx context.Context, after apikey.OrganizationID, limit int) ([]apikey.OrganizationID, error) {
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	rows, err := s.primary.pool.Raw().Query(call, `SELECT DISTINCT organization_id FROM identity_api_keys.keys WHERE tenant_id=$1 AND organization_id IS NOT NULL AND organization_id>$2 ORDER BY organization_id LIMIT $3`, string(s.config.TenantID), string(after), limit)
	if err != nil {
		return nil, nativeError(call, err)
	}
	defer rows.Close()
	var organizations []apikey.OrganizationID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, nativeError(call, err)
		}
		organizations = append(organizations, apikey.OrganizationID(id))
	}
	if err := rows.Err(); err != nil {
		return nil, nativeError(call, err)
	}
	return organizations, nil
}
