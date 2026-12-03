package session

import (
	"errors"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// The browser profile needs an independently scoped session credential and
// synchronizer per member. Eight slots leave room under HTTP's 32-cookie
// envelope for the container, ordinary pre-auth and other selected custody.
const maxSessionSetMembers = 8

var (
	// ErrSessionSetForbidden denies foreign container, origin or membership.
	ErrSessionSetForbidden = errors.New("session: account set access denied")
	// ErrSessionSetConflict denotes a stale set version, existing user slot,
	// or exhausted version range. It never advances the active selection.
	ErrSessionSetConflict = errors.New("session: account set conflict")
	// ErrSessionSetFull denies admission at the configured maximum. The
	// selected policy never evicts another independently authenticated session.
	ErrSessionSetFull = errors.New("session: account set is full")
)

// MaximumSessionsPolicy bounds one browser set. Zero is invalid. The policy
// denies a new enrollment at the maximum; it neither revokes nor evicts.
type MaximumSessionsPolicy struct{ maximum uint8 }

// NewMaximumSessionsPolicy selects a maximum of one to eight members. One
// permits one retained account but no multi-account switching.
func NewMaximumSessionsPolicy(maximum uint8) (MaximumSessionsPolicy, error) {
	if maximum == 0 || maximum > maxSessionSetMembers {
		return MaximumSessionsPolicy{}, ErrInvalidInput
	}
	return MaximumSessionsPolicy{maximum: maximum}, nil
}

// SessionSetMember locates one exact independently authenticated session and
// its dedicated browser slot. It carries no credential, expiry or authority
// snapshot. Session lookup and current version verification remain mandatory.
// The stable session/family IDs survive ordinary credential rotation.
type SessionSetMember struct {
	SessionID string
	FamilyID  string
	UserID    identity.UserID
	Slot      uint8
}

// SessionSetSpec is a credential-free structural storage projection. Tenant,
// audience and origin are exact server-selected bindings. ContainerID and
// slots are locators, not secrets or evidence of browser possession. Version
// zero means uncommitted empty creation. An empty ActiveSessionID does not
// authenticate any of the retained members or imply a fallback.
type SessionSetSpec struct {
	ContainerID     string
	TenantID        identity.TenantID
	Audience        string
	Origin          string
	Version         uint64
	ActiveSessionID string
	Members         []SessionSetMember
}

// SessionSet is an immutable structural account set; copies are safe for
// concurrent reads. The durable owner must read it through its original
// container custody and compare the version at mutation. A reconstructed set
// is neither authentication nor a result of a committed mutation. Zero is invalid.
type SessionSet struct{ state *SessionSetSpec }

// NewSessionSet validates and freezes one structural projection without I/O.
// It admits only a fixed HTTPS origin and separate, unique user/session/family
// and cookie slots. Caller-supplied records must not become primary authority.
func NewSessionSet(in SessionSetSpec) (SessionSet, error) {
	if !validSessionSetScope(in.Scope()) || len(in.Members) > maxSessionSetMembers ||
		in.Version == 0 && len(in.Members) != 0 {
		return SessionSet{}, ErrInvalidInput
	}
	var occupied [maxSessionSetMembers + 1]bool
	active := in.ActiveSessionID == ""
	for i, m := range in.Members {
		if !authorityKey(m.SessionID, 128) || !authorityKey(m.FamilyID, 128) || !authorityKey(string(m.UserID), 128) ||
			m.Slot == 0 || m.Slot > maxSessionSetMembers || occupied[m.Slot] {
			return SessionSet{}, ErrInvalidInput
		}
		for _, seen := range in.Members[:i] {
			if m.SessionID == seen.SessionID || m.FamilyID == seen.FamilyID || m.UserID == seen.UserID {
				return SessionSet{}, ErrInvalidInput
			}
		}
		occupied[m.Slot] = true
		active = active || m.SessionID == in.ActiveSessionID
	}
	if !active {
		return SessionSet{}, ErrInvalidInput
	}
	in.ContainerID = strings.Clone(in.ContainerID)
	in.TenantID = identity.TenantID(strings.Clone(string(in.TenantID)))
	in.Audience = strings.Clone(in.Audience)
	in.Origin = strings.Clone(in.Origin)
	in.ActiveSessionID = strings.Clone(in.ActiveSessionID)
	in.Members = slices.Clone(in.Members)
	for i := range in.Members {
		m := &in.Members[i]
		m.SessionID = strings.Clone(m.SessionID)
		m.FamilyID = strings.Clone(m.FamilyID)
		m.UserID = identity.UserID(strings.Clone(string(m.UserID)))
	}
	return SessionSet{state: &in}, nil
}

// Scope returns the set's exact browser-credential lookup scope, not a
// credential, admission or primary record.
func (s SessionSetSpec) Scope() SessionSetScope {
	return SessionSetScope{ContainerID: s.ContainerID, TenantID: s.TenantID, Audience: s.Audience, Origin: s.Origin}
}

// Bindings returns a detached credential-free storage projection. A zero set
// yields ErrInvalidInput. This projection is not a primary read or a lease.
func (s SessionSet) Bindings() (SessionSetSpec, error) {
	if s.state == nil {
		return SessionSetSpec{}, ErrInvalidInput
	}
	out := *s.state
	out.Members = slices.Clone(out.Members)
	return out, nil
}

func validSessionSetID(id string) bool { return len(id) >= 16 && authorityKey(id, 128) }

func (s SessionSet) includes(r SessionSpec) bool {
	for _, m := range s.state.Members {
		if m.SessionID == r.SessionID {
			return m.FamilyID == r.FamilyID && m.UserID == r.UserID
		}
	}
	return false
}
