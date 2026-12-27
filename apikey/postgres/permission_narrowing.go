package postgres

import (
	"context"
	"errors"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// maximumNarrowingPage bounds one NarrowStalePermissions page.
const maximumNarrowingPage = 256

// PermissionNarrowingConfig selects the tenant and the trusted maintenance
// service actor. The actor is checked per key exactly as the fixed-owner
// PermissionReductionStore checks it: application policy must allow it
// identity.apikey.update on each key's owner, and it gains nothing more.
type PermissionNarrowingConfig struct {
	TenantID             identity.TenantID
	ActorID              identity.ActorID
	ActorPolicyNamespace string
}

func (PermissionNarrowingConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.PermissionNarrowingConfig(redacted)")
}
func (PermissionNarrowingConfig) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }

// PermissionNarrowingCursor is the position after the last key a page
// finished, in (configuration ID, key ID) order. The zero cursor starts a sweep.
type PermissionNarrowingCursor struct {
	ConfigurationID string
	KeyID           apikey.KeyID
}

// PermissionNarrowingFailure is one key a page could not narrow. The next
// sweep re-decides it from current policy.
type PermissionNarrowingFailure struct {
	KeyID apikey.KeyID
	Err   error
}

// PermissionNarrowingPage is one page of NarrowStalePermissions. Next is the
// cursor for the following page; Done reports the sweep finished.
type PermissionNarrowingPage struct {
	Next     PermissionNarrowingCursor
	Done     bool
	Narrowed uint64
	Failed   []PermissionNarrowingFailure
}

// PermissionNarrowingSweeper converges stored API-key grants to current
// permission policy without any caller remembering to reduce them. Each page
// walks the tenant's keys and, for every active key whose grant exceeds its
// owner's current policy, runs the existing fenced permission reduction as
// that key's own command, through the fixed-owner PermissionReductionStore of
// the key's user or organization owner. Run it on a bounded schedule:
// convergence after a policy or role change is at most one interval times the
// number of pages. Verification already enforces current policy on every use,
// so this narrows stored scope; it is not the security boundary.
type PermissionNarrowingSweeper struct {
	users         *Service
	organizations *Service
	config        PermissionNarrowingConfig
}

// NewPermissionNarrowingSweeper validates composition without I/O. users is a
// NewService primary for user-owned keys; organizations, when non-nil, is a
// NewOrganizationService primary for organization-owned keys. Both must select
// a profile PermissionReductionStore supports. A key at the primary's retained
// revision is decided and narrowed under its own stored revision while the
// retained lease is open, and skipped once it closes: verification already
// denies it, and narrowing never renews its cutoff. Keys of a legacy
// configuration are never swept. Under the Revoke disposition a sweep revokes
// irreversibly every key whose owner's current policy dropped a permission,
// dormant ones included, so a transient policy misconfiguration revokes keys
// at the next page; prefer Narrow where that risk matters.
func NewPermissionNarrowingSweeper(users, organizations *Service, c PermissionNarrowingConfig) (*PermissionNarrowingSweeper, error) {
	if !scope(string(c.TenantID)) || !scope(string(c.ActorID)) || !reductionPrimary(users, false, c.ActorPolicyNamespace) || organizations != nil && !reductionPrimary(organizations, true, c.ActorPolicyNamespace) {
		return nil, apikey.ErrInvalid
	}
	return &PermissionNarrowingSweeper{users: users, organizations: organizations, config: c}, nil
}

func (*PermissionNarrowingSweeper) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.PermissionNarrowingSweeper(redacted)")
}

type narrowingRow struct {
	configuration string
	key           apikey.KeyID
	wire          []byte
}

// NarrowStalePermissions runs one page: at most limit (1..256) keys after the
// cursor, bounded as a whole by MaximumDuration. A key that fails is listed
// in Failed, its error joined into the returned error, and never stops the
// page; each reduction is its own command, so one failure rolls back no
// other. A key with nothing to narrow, an inactive key and a key whose owner
// currently cannot use it write nothing. When the page deadline ends the page
// early, Next stays at the last key finished. Pass each Next back until Done.
func (s *PermissionNarrowingSweeper) NarrowStalePermissions(ctx context.Context, after PermissionNarrowingCursor, limit int) (PermissionNarrowingPage, error) {
	if s == nil || ctx == nil || limit < 1 || limit > maximumNarrowingPage || after.KeyID != "" && !scope(string(after.KeyID)) {
		return PermissionNarrowingPage{}, apikey.ErrInvalid
	}
	page, cancel := context.WithTimeout(ctx, s.users.config().MaximumDuration)
	defer cancel()
	rows, err := s.page(page, after, limit)
	if err != nil {
		return PermissionNarrowingPage{}, err
	}
	out := PermissionNarrowingPage{Next: after, Done: len(rows) < limit}
	var failures []error
	authorities := map[narrowingAuthority]apikey.ConfigurationAuthorityBinding{}
	for _, row := range rows {
		narrowed, err := s.narrow(page, row, authorities)
		if page.Err() != nil {
			// Unfinished, not failed: the next page re-decides this key.
			out.Done = false
			if ctx.Err() != nil {
				return out, errors.Join(append(failures, ctx.Err())...)
			}
			return out, errors.Join(failures...)
		}
		if err != nil {
			out.Failed = append(out.Failed, PermissionNarrowingFailure{KeyID: row.key, Err: err})
			failures = append(failures, err)
		} else if narrowed {
			out.Narrowed++
		}
		out.Next = PermissionNarrowingCursor{ConfigurationID: row.configuration, KeyID: row.key}
	}
	return out, errors.Join(failures...)
}

func (s *PermissionNarrowingSweeper) page(ctx context.Context, after PermissionNarrowingCursor, limit int) ([]narrowingRow, error) {
	configurations := []string{s.users.config().Configuration.Spec().ID}
	if s.organizations != nil && s.organizations.config().Configuration.Spec().ID != configurations[0] {
		configurations = append(configurations, s.organizations.config().Configuration.Spec().ID)
	}
	second := configurations[len(configurations)-1]
	rows, err := s.users.pool.Raw().Query(ctx, `SELECT configuration_id,key_id,record FROM identity_api_keys.keys
 WHERE tenant_id=$1 AND configuration_id IN ($2,$3) AND (configuration_id,key_id)>($4,$5)
 ORDER BY configuration_id,key_id LIMIT $6`, string(s.config.TenantID), configurations[0], second, after.ConfigurationID, string(after.KeyID), limit)
	if err != nil {
		return nil, nativeError(ctx, err)
	}
	defer rows.Close()
	var out []narrowingRow
	for rows.Next() {
		var row narrowingRow
		var key string
		if err := rows.Scan(&row.configuration, &key, &row.wire); err != nil {
			return nil, nativeError(ctx, err)
		}
		row.key = apikey.KeyID(key)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, nativeError(ctx, err)
	}
	return out, nil
}

// narrowingAuthority keys the per-page configuration authority read: a
// primary's current and retained profiles share one configuration row, but
// only the retained read holds the retained lease.
type narrowingAuthority struct {
	primary  *Service
	retained bool
}

// narrow decides one key from its owner's current policy and, when the grant
// shrinks, applies the reduction as its own command.
func (s *PermissionNarrowingSweeper) narrow(ctx context.Context, row narrowingRow, authorities map[narrowingAuthority]apikey.ConfigurationAuthorityBinding) (bool, error) {
	primary := s.users
	if s.organizations != nil && row.configuration == s.organizations.config().Configuration.Spec().ID && row.configuration != s.users.config().Configuration.Spec().ID {
		primary = s.organizations
	}
	profile, err := primary.recordConfiguration(row.configuration, row.wire)
	if err != nil {
		return false, identity.UnavailableError{}
	}
	record, err := decodeRecord(row.wire, profile)
	if err != nil {
		return false, identity.UnavailableError{}
	}
	if record.Status != apikey.KeyActive {
		return false, nil
	}
	owner := record.Owner.Spec()
	if owner.Kind == apikey.OwnerOrganization {
		if s.organizations == nil {
			return false, nil
		}
		primary = s.organizations
	}
	base, retained := primary, primary.isRetainedRevision(profile)
	if retained {
		// The policy-bound retained profile exists only while its lease is
		// open; a closed lease leaves the key to verification and retire.
		selected, err := primary.selectedConfiguration(profile.Spec().ID, profile.Spec().Revision)
		if err != nil {
			return false, nil
		}
		primary = primary.withConfiguration(selected)
	}
	// One configuration authority read per primary and profile per page.
	slot := narrowingAuthority{primary: base, retained: retained}
	configuration, ok := authorities[slot]
	if !ok {
		var err error
		if configuration, err = primary.configurationAuthority(ctx, s.config.TenantID); err != nil {
			return false, err
		}
		authorities[slot] = configuration
	}
	binding := sourceBindingForRecord(record, configuration)
	var current apikey.CurrentAuthority
	var store *PermissionReductionStore
	if owner.Kind == apikey.OwnerOrganization {
		observed, err := primary.ObserveOrganizationSourceAuthority(ctx, apikey.OrganizationSourceAuthorityBinding(binding))
		if errors.Is(err, apikey.ErrDenied) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		record, current = observed.Record, currentOrganizationReductionAuthority(observed)
		store, err = NewOrganizationPermissionReductionStore(base, OrganizationPermissionReductionStoreConfig{TenantID: s.config.TenantID, OrganizationID: owner.OrganizationID, ActorID: s.config.ActorID, ActorPolicyNamespace: s.config.ActorPolicyNamespace})
		if err != nil {
			return false, err
		}
	} else {
		observed, err := primary.ObserveSourceAuthority(ctx, binding)
		if errors.Is(err, apikey.ErrDenied) {
			// The owner or key cannot currently authenticate; verification
			// denies it, and a later sweep re-decides it.
			return false, nil
		}
		if err != nil {
			return false, err
		}
		record, current = observed.Record, currentReductionAuthority(observed)
		store, err = NewPermissionReductionStore(base, PermissionReductionStoreConfig{TenantID: s.config.TenantID, UserID: owner.UserID, ActorID: s.config.ActorID, ActorPolicyNamespace: s.config.ActorPolicyNamespace})
		if err != nil {
			return false, err
		}
	}
	// The store is composed on the current profile and then bound, like the
	// legacy store, to the key's own profile for decoding, the decision and
	// the fences, which hold the retained lease at database time.
	store.primary = primary
	command, err := identity.NewCommandID()
	if err != nil {
		return false, err
	}
	decision, err := (apikey.ScopePolicy{}).DecidePermissionReduction(command, record, current, primary.config().Configuration, current.VerifiedAt)
	if errors.Is(err, apikey.ErrNoReduction) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	result, err := store.ApplyPermissionReduction(ctx, decision)
	if err != nil {
		return false, err
	}
	return result.Outcome == identity.CommitOutcomeCommitted, nil
}
