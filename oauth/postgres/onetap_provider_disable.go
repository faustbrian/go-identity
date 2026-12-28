package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// OneTapProviderAuthority selects one registered connection epoch, not a
// protocol configuration version or lifecycle acknowledgement. It borrows the
// existing authority and its pool. The zero value is invalid; concurrent reads
// are safe. Keep the pool alive through the One Tap services' lifetime.
type OneTapProviderAuthority struct {
	// A closure also hides private policy when fmt traverses an unexported
	// caller field and does not invoke Format.
	original func() oneTapProviderSelection
}

type oneTapProviderSelection struct {
	authority *ProviderAuthority
	key       ProviderAuthorityKey
	epoch     uint64
}

// NewOneTapProviderAuthority freezes a trusted deployment selection without IO.
// Runtime admission requires the exact enabled primary epoch. A newer epoch,
// including re-enable of the same protocol profile, cannot revive old flows.
func NewOneTapProviderAuthority(authority *ProviderAuthority, key ProviderAuthorityKey, epoch uint64) (*OneTapProviderAuthority, error) {
	if authority == nil || authority.pool == nil || authority.pool.Raw() == nil || !validProviderAuthorityKey(key) || epoch == 0 {
		return nil, identity.InvalidInputError{Field: "oauth_onetap_provider_authority"}
	}
	selected := oneTapProviderSelection{authority: authority, key: key, epoch: epoch}
	return &OneTapProviderAuthority{original: func() oneTapProviderSelection { return selected }}, nil
}

func (s *OneTapStartService) bindProviderAuthority() error {
	c := s.config()
	selection := c.ProviderAuthority
	if selection == nil {
		return nil
	}
	if selection.original == nil {
		return identity.InvalidInputError{Field: "oauth_onetap_provider_authority"}
	}
	a := selection.original()
	if a.authority == nil || a.authority.pool == nil ||
		a.authority.pool.Raw() != s.pool.Raw() || a.epoch == 0 || a.key.TenantID != c.TenantID || a.key.ProviderID != s.selected.ProviderID {
		return identity.InvalidInputError{Field: "oauth_onetap_provider_authority"}
	}
	if err := s.wrapProfile(func(inner [32]byte) ([32]byte, error) {
		frame, err := json.Marshal(struct {
			Domain, Table string
			Profile       [32]byte
			Key           ProviderAuthorityKey
			Epoch         uint64
		}{"identity-onetap-provider-authority-v1", a.authority.table, inner, a.key, a.epoch})
		if err != nil {
			return [32]byte{}, err
		}
		return sha256.Sum256(frame), nil
	}); err != nil {
		return identity.UnavailableError{}
	}
	// Copy the selection: callers can replace an exported pointed-to value,
	// but cannot change the service's already-bound deployment epoch.
	selected := *selection
	c.ProviderAuthority = &selected
	s.config = func() OneTapStartConfig { return c }
	return nil
}

// Lock the existing primary authority inside the protected Work. Holding its
// shared row lock through commit serializes effects against operator disable;
// an outside-transaction Current read would leave a check/commit race.
// requireProviderAuthority fences the selected epoch inside Work. A refused
// claim here is the race backstop: the kernel answers it as Unavailable with
// nothing committed, and a retry meets the definite pre-reservation refusal.
func (s *OneTapStartService) requireProviderAuthority(ctx context.Context, w kernel.Work) error {
	c := s.config()
	if c.ProviderAuthority == nil {
		return nil
	}
	a := c.ProviderAuthority.original()
	tenant, provider := string(a.key.TenantID), a.key.ProviderID
	claim := s.oneTapPopupProfile()
	if claim != "" {
		// The first popup start claims an unclaimed row before taking its share
		// lock. A racing first claim waits on the row lock, then matches nothing
		// and reads the winner's claim below.
		if _, err := w.Exec(ctx, oneTapProviderProfileClaimSQL(a.authority.table), tenant, provider, claim); err != nil {
			return err
		}
	}
	rows, err := w.Query(ctx, oneTapProviderAuthoritySQL(a.authority.table), tenant, provider,
		strconv.FormatUint(a.epoch, 10), strconv.FormatUint(s.selected.ProviderVersion, 10))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var enabled bool
	var claimed *string
	if err := rows.Scan(&enabled, &claimed); err != nil {
		return err
	}
	if !enabled {
		return identity.ForbiddenError{}
	}
	if claim != "" && (claimed == nil || *claimed != claim) {
		return OneTapProviderProfileClaimedError{}
	}
	return nil
}

func oneTapProviderAuthoritySQL(table string) string {
	return `SELECT enabled,onetap_popup_profile FROM ` + table + ` WHERE tenant_id=$1 AND provider_id=$2
 AND version=$3::numeric AND profile_version=$4::numeric AND enabled FOR SHARE`
}

func oneTapProviderProfileClaimSQL(table string) string {
	return `UPDATE ` + table + ` SET onetap_popup_profile=$3 WHERE tenant_id=$1 AND provider_id=$2 AND onetap_popup_profile IS NULL`
}

// OneTapProviderProfileClaimedError refuses a popup One Tap start or callback
// whose provider authority another popup credential profile already claimed.
// A Google popup and a signed-assertion popup of one provider client would
// store indistinguishable flows in one schema. It is a ForbiddenError.
type OneTapProviderProfileClaimedError struct{}

func (OneTapProviderProfileClaimedError) Error() string {
	return "identity: One Tap provider authority claimed by another popup profile"
}

// Unwrap reports the refusal as Forbidden.
func (OneTapProviderProfileClaimedError) Unwrap() error { return identity.ForbiddenError{} }

// oneTapPopupProfile names the popup credential profile that claims the
// provider authority; a redirect start stores distinguishable flows and claims
// nothing.
func (s *OneTapStartService) oneTapPopupProfile() string {
	switch {
	case s.selected.Mode != session.PreAuthProviderCallback:
		return ""
	case s.credentialProfile == oneTapSignedAssertion:
		return "signed-assertion"
	default:
		return "google"
	}
}

// refuseClaimedProviderProfile answers a definite claimed-by-another-profile
// refusal before any command is reserved. The in-Work claim stays the
// authority; this read only keeps the steady state out of the journal.
func (s *OneTapStartService) refuseClaimedProviderProfile(ctx context.Context) error {
	c := s.config()
	claim := s.oneTapPopupProfile()
	if c.ProviderAuthority == nil || claim == "" {
		return nil
	}
	a := c.ProviderAuthority.original()
	var claimed *string
	err := s.pool.Raw().QueryRow(ctx, `SELECT onetap_popup_profile FROM `+a.authority.table+` WHERE tenant_id=$1 AND provider_id=$2`,
		string(a.key.TenantID), a.key.ProviderID).Scan(&claimed)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return identity.UnavailableError{}
	}
	if claimed != nil && *claimed != claim {
		return OneTapProviderProfileClaimedError{}
	}
	return nil
}

// Format hides the deployment's correlated authority selection.
func (*OneTapProviderAuthority) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OneTapProviderAuthority(redacted)"))
}

// MarshalJSON refuses accidental private configuration export.
func (*OneTapProviderAuthority) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses accidental private configuration export.
func (*OneTapProviderAuthority) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
