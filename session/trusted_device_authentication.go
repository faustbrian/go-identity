package session

import (
	"fmt"
	"io"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// TrustedDeviceAuthenticationSpec records the device and factor generations
// checked against the exact password primary and browser continuation.
// ValidUntil bounds that check, not the resulting session's lifetime.
type TrustedDeviceAuthenticationSpec struct {
	TenantID                                    identity.TenantID
	UserID                                      identity.UserID
	CommandID, PrimaryCommandID, ContinuationID identity.CommandID
	ContinuationScopeDigest                     [32]byte
	ContinuationVersion                         uint64
	DeviceID, DeviceOriginCommandID             identity.CommandID
	DeviceVersion                               uint64
	FactorID                                    string
	EnrollmentVersion, FactorAuthorityVersion   uint64
	Remember                                    RememberPolicySpec
	CheckedAt, ValidUntil                       time.Time
}

// TrustedDeviceAuthentication freezes historical metadata. This value is not a
// fresh factor, credential, risk result, or authorization to issue a session.
type TrustedDeviceAuthentication struct {
	state *TrustedDeviceAuthenticationSpec
}

// NewTrustedDeviceAuthentication validates and copies historical metadata. It
// does not read current authority, consume a device, or extend any lifetime.
func NewTrustedDeviceAuthentication(p TrustedDeviceAuthenticationSpec) (TrustedDeviceAuthentication, error) {
	commands := [...]identity.CommandID{p.CommandID, p.PrimaryCommandID, p.ContinuationID, p.DeviceOriginCommandID}
	for i, command := range commands {
		if !validTrustedDeviceID(command) {
			return TrustedDeviceAuthentication{}, ErrInvalidSession
		}
		for _, earlier := range commands[:i] {
			if command == earlier {
				return TrustedDeviceAuthentication{}, ErrInvalidSession
			}
		}
	}
	if !authorityKey(string(p.TenantID), 128) || !authorityKey(string(p.UserID), 128) ||
		!validTrustedDeviceID(p.DeviceID) || !validTrustedDeviceID(identity.CommandID(p.FactorID)) ||
		p.ContinuationScopeDigest == ([32]byte{}) || p.ContinuationVersion == 0 || p.DeviceVersion == 0 ||
		p.EnrollmentVersion == 0 || p.FactorAuthorityVersion == 0 || !validTime(p.CheckedAt) ||
		!validTime(p.ValidUntil) || !p.CheckedAt.Before(p.ValidUntil) {
		return TrustedDeviceAuthentication{}, ErrInvalidSession
	}
	if _, err := NewRememberPolicy(p.Remember); err != nil {
		return TrustedDeviceAuthentication{}, ErrInvalidSession
	}
	p.TenantID = identity.TenantID(strings.Clone(string(p.TenantID)))
	p.UserID = identity.UserID(strings.Clone(string(p.UserID)))
	p.CommandID = cloneDeviceCommandID(p.CommandID)
	p.PrimaryCommandID = cloneDeviceCommandID(p.PrimaryCommandID)
	p.ContinuationID = cloneDeviceCommandID(p.ContinuationID)
	p.DeviceID = cloneDeviceCommandID(p.DeviceID)
	p.DeviceOriginCommandID = cloneDeviceCommandID(p.DeviceOriginCommandID)
	p.FactorID = strings.Clone(p.FactorID)
	p.CheckedAt, p.ValidUntil = p.CheckedAt.UTC().Round(0), p.ValidUntil.UTC().Round(0)
	return TrustedDeviceAuthentication{state: &p}, nil
}

func validTrustedDeviceID(id identity.CommandID) bool {
	_, err := identity.ParseCommandID(string(id))
	return err == nil
}

func cloneDeviceCommandID(id identity.CommandID) identity.CommandID {
	return identity.CommandID(strings.Clone(string(id)))
}

func (p TrustedDeviceAuthenticationSpec) matchesSession(s SessionSpec, a AuthoritySnapshotSpec) bool {
	primary := s.Authentication.Proof
	remember, err := s.Remember.Bindings()
	return err == nil && p.TenantID == s.TenantID && p.UserID == s.UserID && p.Remember == remember &&
		primary.Method == "password" && primary.Purpose == PasswordMFAPrimaryPurpose &&
		primary.Assurance == auth.AssuranceSingleFactor && string(primary.ID) == string(p.PrimaryCommandID) &&
		a.Factor.Present && a.Factor.Binding.Version == p.FactorAuthorityVersion && !a.Organization.Present && !a.Passkey.Present &&
		!p.CheckedAt.Before(primary.IssuedAt) && !p.ValidUntil.After(primary.ExpiresAt) &&
		!s.IssuedAt.Before(p.CheckedAt) && s.IssuedAt.Before(p.ValidUntil)
}

// Bindings returns immutable historical metadata for explicit trusted storage.
func (d TrustedDeviceAuthentication) Bindings() (TrustedDeviceAuthenticationSpec, error) {
	if d.state == nil {
		return TrustedDeviceAuthenticationSpec{}, ErrInvalidSession
	}
	return *d.state, nil
}

// NewSessionWithTrustedDevice reconstructs the original password primary and
// historical device check without conferring fresh-factor assurance.
func NewSessionWithTrustedDevice(s SessionSpec, d TrustedDeviceAuthentication) (Session, error) {
	if d.state == nil {
		return Session{}, ErrInvalidSession
	}
	return newSessionWithAuthentication(s, OTPAuthentication{}, MagicLinkAuthentication{}, MFAAuthentication{}, d)
}

// NewSessionWithTrustedDeviceAndCSRF also retains the exact synchronizer state.
func NewSessionWithTrustedDeviceAndCSRF(s SessionSpec, d TrustedDeviceAuthentication, csrf CSRFState) (Session, error) {
	r, err := NewSessionWithTrustedDevice(s, d)
	if err != nil {
		return Session{}, err
	}
	return attachCSRF(r, csrf)
}

// TrustedDeviceAuthentication returns historical device metadata, never a
// verified factor or current authority. The zero value denotes no such check.
func (s Session) TrustedDeviceAuthentication() TrustedDeviceAuthentication {
	if s.state == nil {
		return TrustedDeviceAuthentication{}
	}
	return s.state.device
}

func trustedDeviceSpec(s Session) TrustedDeviceAuthenticationSpec {
	p, _ := s.TrustedDeviceAuthentication().Bindings()
	return p
}

// Format redacts correlated account, device and continuation identifiers.
func (TrustedDeviceAuthentication) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "session.TrustedDeviceAuthentication(redacted)")
}

// MarshalJSON denies implicit encoding; trusted stores use Bindings.
func (TrustedDeviceAuthentication) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit encoding and map-key disclosure.
func (TrustedDeviceAuthentication) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
