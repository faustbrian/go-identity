package postgres

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The existing exact key lock serializes native writers. A read precedes the
// conditional write so coalesced successes do not even lock/write a usage tuple.
// Usage never enters canonical credential bytes or any security epoch.
func (p *verificationPhase) observeUsage(ctx context.Context, w kernel.Work, record apikey.Record) error {
	observer := p.service.config().Usage
	if observer == nil {
		return nil
	}
	args := []any{string(p.binding.TenantID), record.ConfigurationID, string(record.ID)}
	rows, err := w.Query(ctx, lookupUsageSQL, args...)
	if err != nil {
		return err
	}
	var previous time.Time
	if rows.Next() {
		var interval int64
		if rows.Scan(&previous, &interval) != nil || interval != observer.MinimumInterval().Microseconds() || !exactTime(previous) || rows.Next() {
			rows.Close()
			return identity.UnavailableError{}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	at, write, err := observer.Observe(previous, p.snapshot.Verified)
	if err != nil {
		return identity.UnavailableError{}
	}
	if !write {
		return nil
	}
	args = append(args, at, observer.MinimumInterval().Microseconds())
	changed, err := w.Exec(ctx, persistUsageSQL, args...)
	if err != nil {
		return err
	}
	if changed != 1 {
		return identity.UnavailableError{}
	}
	return nil
}

const lookupUsageSQL = `SELECT last_used_at,minimum_interval_us FROM identity_api_keys.usage
 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`

// SQL repeats the immutable interval and exact elapsed-microsecond bound at the
// owning write. Numeric timestamp differences avoid float interval rounding.
const persistUsageSQL = `INSERT INTO identity_api_keys.usage(tenant_id,configuration_id,key_id,last_used_at,minimum_interval_us)
 VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(tenant_id,configuration_id,key_id) DO UPDATE
 SET last_used_at=EXCLUDED.last_used_at
 WHERE identity_api_keys.usage.minimum_interval_us=EXCLUDED.minimum_interval_us
 AND EXTRACT(EPOCH FROM(EXCLUDED.last_used_at-identity_api_keys.usage.last_used_at))*1000000>=EXCLUDED.minimum_interval_us`

// Records have already passed existing current owner/tenant/configuration
// admission. The bounded pair seek does not infer a subject or supply authority.
func (s *Service) projectUsage(ctx context.Context, tenant identity.TenantID, records []apikey.Record) error {
	observer := s.config().Usage
	if observer == nil || len(records) == 0 {
		return nil
	}
	if len(records) > 200 {
		return apikey.ErrInvalid
	}
	configurations := make([]string, len(records))
	keys := make([]string, len(records))
	for i, record := range records {
		configurations[i], keys[i] = record.ConfigurationID, string(record.ID)
	}
	rows, err := s.pool.Raw().Query(ctx, projectUsageSQL, string(tenant), configurations, keys)
	if err != nil {
		return nativeError(ctx, err)
	}
	defer rows.Close()
	seen := make([]bool, len(records))
	for rows.Next() {
		var configuration, key string
		var at *time.Time
		var interval *int64
		if err := rows.Scan(&configuration, &key, &at, &interval); err != nil {
			return nativeError(ctx, err)
		}
		index := slices.IndexFunc(records, func(record apikey.Record) bool {
			return record.ConfigurationID == configuration && string(record.ID) == key
		})
		if index < 0 || seen[index] || (at == nil) != (interval == nil) {
			return identity.UnavailableError{}
		}
		seen[index] = true
		if at != nil {
			if !exactTime(*at) || *interval != observer.MinimumInterval().Microseconds() {
				return identity.UnavailableError{}
			}
			records[index].LastUsedAt = at.UTC()
		}
	}
	if err := rows.Err(); err != nil {
		return nativeError(ctx, err)
	}
	if slices.Contains(seen, false) {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

// Each validated returned key supplies one unique PK seek. LATERAL LIMIT1 keeps
// selected page work tied to its bounded pairs rather than tenant cardinality.
const projectUsageSQL = `SELECT selected.configuration_id,selected.key_id,observed.last_used_at,observed.minimum_interval_us
 FROM unnest($2::text[],$3::text[]) AS selected(configuration_id,key_id)
 LEFT JOIN LATERAL(SELECT last_used_at,minimum_interval_us FROM identity_api_keys.usage
 WHERE tenant_id=$1 AND configuration_id=selected.configuration_id AND key_id=selected.key_id LIMIT 1) AS observed ON true`
