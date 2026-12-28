package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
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
	if !s.providerEpochSelectable() || a.authority == nil || a.authority.pool == nil ||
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
func (s *OneTapStartService) requireProviderAuthority(ctx context.Context, w kernel.Work) error {
	c := s.config()
	if c.ProviderAuthority == nil {
		return nil
	}
	a := c.ProviderAuthority.original()
	rows, err := w.Query(ctx, oneTapProviderAuthoritySQL(a.authority.table), string(a.key.TenantID), a.key.ProviderID,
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
	if err := rows.Scan(&enabled); err != nil {
		return err
	}
	if !enabled {
		return identity.ForbiddenError{}
	}
	return nil
}

func oneTapProviderAuthoritySQL(table string) string {
	return `SELECT enabled FROM ` + table + ` WHERE tenant_id=$1 AND provider_id=$2
 AND version=$3::numeric AND profile_version=$4::numeric AND enabled FOR SHARE`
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

// providerEpochSelectable reports whether this start profile can be fenced by,
// and retired under, one registered provider epoch: a direct assertion, or a
// redirect-mode start, whose sealed custody retirement can open. The popup
// Google-credential profile cannot select one.
func (s *OneTapStartService) providerEpochSelectable() bool {
	return s.credentialProfile == oneTapSignedAssertion || s.selected.Mode == session.PreAuthProviderRedirect
}
