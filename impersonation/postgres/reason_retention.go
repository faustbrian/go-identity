package impersonationpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

// ReasonErasurePage reports one tenant-local bounded scan. Next is the last
// examined grant, including held grants; restart at an empty cursor on the next
// sweep so releasing a hold makes previously protected reasons eligible.
type ReasonErasurePage struct {
	Scanned int
	Erased  int
	Next    impersonation.GrantID
}

// EraseExpiredReasons removes only expired terminal encrypted reason custody.
// It is an explicitly enabled operator operation, not an administrator endpoint.
// It never removes grant lineage, command mappings, or safe command receipts.
// Limit is 1–100 examined grants, not a promise of that many erasures. Every
// grant commits independently. On failure the returned page contains only
// acknowledged progress; repeat from Next to reconcile an uncertain commit.
// Only ciphertext in this primary store is erased; backups remain the backup
// owner's responsibility. No background worker or transport is installed.
func (s *Service) EraseExpiredReasons(ctx context.Context, tenant identity.TenantID, after impersonation.GrantID, limit int) (ReasonErasurePage, error) {
	var page ReasonErasurePage
	if s == nil || ctx == nil || s.pool == nil || s.pool.Raw() == nil ||
		!validReasonRetentionConfig(s.config) || s.config.ReasonRetentionPeriod == 0 ||
		!validStorageID(string(tenant)) || after != "" && !validStoredGrantKey(tenant, after) || limit < 1 || limit > 100 {
		return page, impersonation.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	rows, err := s.pool.Raw().Query(bounded, reasonErasurePageSQL, string(tenant), string(after), limit)
	if err != nil {
		return page, storageReadError(bounded)
	}
	var grants []impersonation.GrantID
	for rows.Next() {
		var grant impersonation.GrantID
		if rows.Scan(&grant) != nil || !validStoredGrantKey(tenant, grant) || grant <= after || len(grants) >= limit {
			rows.Close()
			return page, storageReadError(bounded)
		}
		grants = append(grants, grant)
		after = grant
	}
	rows.Close()
	if rows.Err() != nil || bounded.Err() != nil {
		return page, storageReadError(bounded)
	}
	for _, grant := range grants {
		erased, err := s.eraseExpiredGrantReasons(bounded, tenant, grant)
		if err != nil {
			return page, err
		}
		page.Scanned++
		page.Next = grant
		if erased {
			page.Erased++
		}
	}
	return page, nil
}

func validReasonRetentionConfig(config Config) bool {
	period, revision := config.ReasonRetentionPeriod, config.ReasonRetentionPolicyVersion
	if period == 0 {
		return revision == 0
	}
	return revision != 0 && period >= time.Microsecond && period%time.Microsecond == 0
}
