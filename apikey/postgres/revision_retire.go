package postgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	"github.com/jackc/pgx/v5"
)

// ErrSchemaNotReady reports that a deployment prerequisite migration is not
// installed or its index is not yet valid. It is not an authorization
// refusal: apply the named migration and call again.
var ErrSchemaNotReady = errors.New("apikey/postgres: required schema not installed")

// maximumRetirePage bounds the key rows one retire page converts.
const maximumRetirePage = 256

// RetireConfigurationRevision is explicit trusted deployment maintenance
// that removes the installed retained revision after its cutoff, so a later
// MigrateConfigurationRevision can adopt the next revision. Call it on a
// Service still configured with that RetainedRevision until it reports done,
// then drop RetainedRevision from every instance before adopting again.
//
// Each call converts up to limit terminal key rows still at the retained
// revision to the current revision, which the revision rule makes lossless:
// both profiles are identical apart from revision and state, and only the
// stored revision changes. A live key at the retained revision, or a command
// effect of such a key, refuses with ConflictError: run DeleteExpired, which
// tombstones those keys after the cutoff, and PurgeCommandEvidence first.
// When no such row remains, a final step removes the retained row and
// advances the configuration epoch from expectedVersion. A tenant with no
// retained row and the current configuration reports done, so reruns are
// safe. It needs the (tenant_id,key_id) command-effects index that
// UserAnonymizationMigrationSource installs.
func (s *Service) RetireConfigurationRevision(ctx context.Context, tenant identity.TenantID, expectedVersion uint64, limit int) (bool, error) {
	if s == nil || s.config == nil || ctx == nil || !scope(string(tenant)) || expectedVersion == 0 || expectedVersion == ^uint64(0) || limit < 1 || limit > maximumRetirePage || s.config().RetainedRevision == nil {
		return false, apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	var indexed bool
	if err := s.pool.Raw().QueryRow(call, retireEffectsIndexReadySQL).Scan(&indexed); err != nil {
		return false, nativeError(call, err)
	}
	if !indexed {
		return false, ErrSchemaNotReady
	}
	current, err := configurationDigest(s.issuanceConfiguration)
	if err != nil {
		return false, err
	}
	converted, done, err := s.retirePage(call, tenant, current, limit)
	if err != nil || done || converted > 0 {
		return done, err
	}
	return s.retireFinal(call, tenant, expectedVersion, current)
}

// retirePage converts one page of terminal retained-revision rows. It holds
// the retained row FOR SHARE, as terminal writers do, so verification, which
// locks only the configuration row, is not stalled.
func (s *Service) retirePage(ctx context.Context, tenant identity.TenantID, current [32]byte, limit int) (int, bool, error) {
	tx, err := s.pool.Raw().Begin(ctx)
	if err != nil {
		return 0, false, nativeError(ctx, err)
	}
	defer rollbackRetire(ctx, tx)
	id := s.issuanceConfiguration.Spec().ID
	parent, digest, enabled, err := retireParent(ctx, tx, tenant, id, "")
	if err != nil {
		return 0, false, err
	}
	present, err := s.lockRetiredRow(ctx, tx, tenant, parent, "FOR SHARE")
	if err != nil {
		return 0, false, err
	}
	if !present {
		if !enabled || !bytes.Equal(digest, current[:]) {
			return 0, false, identity.ConflictError{}
		}
		return 0, true, tx.Commit(ctx)
	}
	retained := s.config().RetainedRevision.Configuration
	rows, err := tx.Query(ctx, retireRowsSQL, string(tenant), id, strconv.FormatUint(retained.Spec().Revision, 10), limit)
	if err != nil {
		return 0, false, nativeError(ctx, err)
	}
	type row struct {
		key  string
		wire []byte
	}
	var page []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.key, &r.wire); err != nil {
			rows.Close()
			return 0, false, nativeError(ctx, err)
		}
		page = append(page, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, false, nativeError(ctx, err)
	}
	for _, r := range page {
		wire, err := s.retiredRecord(ctx, tx, tenant, r.key, r.wire)
		if err != nil {
			return 0, false, err
		}
		tag, err := tx.Exec(ctx, `UPDATE identity_api_keys.keys SET record=$4 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3 AND record=$5`, string(tenant), id, r.key, wire, r.wire)
		if err != nil {
			return 0, false, nativeError(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return 0, false, identity.ConflictError{}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, nativeError(ctx, err)
	}
	return len(page), false, nil
}

// retiredRecord re-encodes one terminal retained-revision row at the current
// revision. A live key, or a command effect of the key that still holds the
// retained encoding, refuses. The result must decode back to the same record.
func (s *Service) retiredRecord(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, key string, wire []byte) ([]byte, error) {
	retained := s.config().RetainedRevision.Configuration
	record, err := decodeRecord(wire, retained)
	if err != nil || string(record.ID) != key {
		return nil, identity.UnavailableError{}
	}
	if record.Status == apikey.KeyActive {
		return nil, identity.ConflictError{}
	}
	var effect bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$2)`, string(tenant), key).Scan(&effect); err != nil {
		return nil, nativeError(ctx, err)
	}
	if effect {
		return nil, identity.ConflictError{}
	}
	want := record
	want.ConfigurationRevision = s.issuanceConfiguration.Spec().Revision
	out, err := encodeRecord(want, s.issuanceConfiguration)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	back, err := decodeRecord(out, s.issuanceConfiguration)
	if err != nil || !reflect.DeepEqual(back, want) {
		return nil, identity.UnavailableError{}
	}
	return out, nil
}

// retireFinal removes the retained row once no retained-revision row
// remains, in writer lock order: configuration row, then retained row.
func (s *Service) retireFinal(ctx context.Context, tenant identity.TenantID, expectedVersion uint64, current [32]byte) (bool, error) {
	tx, err := s.pool.Raw().Begin(ctx)
	if err != nil {
		return false, nativeError(ctx, err)
	}
	defer rollbackRetire(ctx, tx)
	id := s.issuanceConfiguration.Spec().ID
	parent, digest, enabled, err := retireParent(ctx, tx, tenant, id, " FOR UPDATE")
	if err != nil {
		return false, err
	}
	present, err := s.lockRetiredRow(ctx, tx, tenant, parent, "FOR UPDATE")
	if err != nil {
		return false, err
	}
	if !enabled || !bytes.Equal(digest, current[:]) {
		return false, identity.ConflictError{}
	}
	if !present {
		return true, tx.Commit(ctx)
	}
	if parent != expectedVersion || parent == ^uint64(0) {
		return false, identity.ConflictError{}
	}
	var remaining bool
	if err := tx.QueryRow(ctx, retireRemainingSQL, string(tenant), id, strconv.FormatUint(s.config().RetainedRevision.Configuration.Spec().Revision, 10)).Scan(&remaining); err != nil {
		return false, nativeError(ctx, err)
	}
	if remaining {
		return false, tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`, string(tenant), id); err != nil {
		return false, nativeError(ctx, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE identity_api_keys.configurations SET authority_version=authority_version+1 WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version=$3::numeric`, string(tenant), id, strconv.FormatUint(expectedVersion, 10))
	if err != nil {
		return false, nativeError(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return false, identity.ConflictError{}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, nativeError(ctx, err)
	}
	return true, nil
}

// rollbackRetire releases an unfinished retire transaction even after caller
// cancellation, within its own bound. A committed transaction ignores it.
func rollbackRetire(ctx context.Context, tx pgx.Tx) {
	//glippy:ignore context/no-background -- Roll back the bounded transaction even after caller cancellation, within its own 3s bound.
	release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	_ = tx.Rollback(release)
}

func retireParent(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, id, lock string) (uint64, []byte, bool, error) {
	var version string
	var digest []byte
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT authority_version::text,configuration_digest,enabled FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`+lock, string(tenant), id).Scan(&version, &digest, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, false, identity.ConflictError{}
	}
	if err != nil {
		return 0, nil, false, nativeError(ctx, err)
	}
	n, err := positive(version)
	if err != nil {
		return 0, nil, false, err
	}
	return n, digest, enabled, nil
}

// lockRetiredRow locks and validates the exact installed retained row and
// requires its cutoff to have passed by database time. A missing row reports
// false: a concurrent final step already retired it.
func (s *Service) lockRetiredRow(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, parent uint64, lock string) (bool, error) {
	var r retainedRevisionAuthority
	var now time.Time
	err := tx.QueryRow(ctx, retainedRevisionQuery+` `+lock, string(tenant), s.issuanceConfiguration.Spec().ID).Scan(&r.currentRevision, &r.currentDigest, &r.retainedRevision, &r.retainedDigest, &r.epoch, &r.until, &r.enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, nativeError(ctx, err)
	}
	if err := r.validateInstalled(s, parent); err != nil {
		return false, identity.ConflictError{}
	}
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return false, nativeError(ctx, err)
	}
	if now.Before(r.until) {
		return false, identity.ConflictError{}
	}
	return true, nil
}

// retireRowsSQL selects key rows still stored at the retained revision.
// Converted rows drop out, so an empty page means none remain.
const retireRowsSQL = `SELECT key_id,record FROM identity_api_keys.keys
 WHERE tenant_id=$1 AND configuration_id=$2
 AND (convert_from(record,'UTF8')::jsonb->>'ConfigurationRevision')::numeric=$3::numeric
 ORDER BY key_id LIMIT $4 FOR UPDATE`

const retireRemainingSQL = `SELECT EXISTS(SELECT 1 FROM identity_api_keys.keys
 WHERE tenant_id=$1 AND configuration_id=$2
 AND (convert_from(record,'UTF8')::jsonb->>'ConfigurationRevision')::numeric=$3::numeric)`

const retireEffectsIndexReadySQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('identity_api_keys.identity_api_keys_command_effects_key')
 AND i.indrelid=pg_catalog.to_regclass('identity_api_keys.command_effects')
 AND i.indisvalid AND i.indisready AND i.indislive)`
