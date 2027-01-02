package mfa

import (
	"fmt"
	"log/slog"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// TrustedDevice is a secret-free, authorized metadata projection, not a
// credential, authenticated identity or permission to skip MFA. It contains no
// bearer, session key or reusable authority. Callers treat returned values as
// immutable snapshots; changing a field cannot change stored authority.
// Direct diagnostics redact the stable device and subject identifiers. Explicit
// JSON encoding is permitted only where the caller already authorizes this DTO.
// The zero value is invalid.
type TrustedDevice struct {
	ID        TrustedDeviceID
	SubjectID identity.SubjectID
	ExpiresAt time.Time
	Version   uint64
}

// NewTrustedDevice constructs the catalogue's safe metadata shell. It validates
// the device ID, exact directory subject, positive version and representable expiry,
// but performs no lookup, authorization, time renewal or credential validation.
// An expired projection can still describe a retained record. Invalid metadata
// returns InvalidInputError without retaining or disclosing the supplied values.
func NewTrustedDevice(id TrustedDeviceID, subject identity.SubjectID, expiresAt time.Time, version uint64) (TrustedDevice, error) {
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return TrustedDevice{}, identity.InvalidInputError{Field: "trusted_device"}
	}
	if _, err := identity.ParseIdentifierID(string(subject)); err != nil {
		return TrustedDevice{}, identity.InvalidInputError{Field: "trusted_device"}
	}
	if !trustedDeviceTime(expiresAt) || version == 0 {
		return TrustedDevice{}, identity.InvalidInputError{Field: "trusted_device"}
	}
	return TrustedDevice{ID: id, SubjectID: subject, ExpiresAt: expiresAt, Version: version}, nil
}

// TrustedDevicePolicy is immutable selected timing configuration, safe to copy
// and read concurrently. It grants no credential or authentication authority.
// The zero value is invalid; there are no implicit deployment defaults.
type TrustedDevicePolicy struct {
	ttl, rotateAfter time.Duration
}

// NewTrustedDevicePolicy selects an explicit TTL of 1..90 fixed 24-hour days
// and rotation threshold of 1 hour..7 fixed 24-hour days, including endpoints.
// These independent bounds come from REFERENCE_CONFIGURATION.md's trusted-device
// profile; the reference composition selects 30 days and 24 hours explicitly.
// A threshold at or beyond TTL permits expiry before rotation. Invalid bounds
// return InvalidInputError with no policy; no value is clamped or defaulted.
func NewTrustedDevicePolicy(ttl, rotateAfter time.Duration) (TrustedDevicePolicy, error) {
	if ttl < 24*time.Hour || ttl > 90*24*time.Hour || rotateAfter < time.Hour || rotateAfter > 7*24*time.Hour {
		return TrustedDevicePolicy{}, identity.InvalidInputError{Field: "trusted_device_policy"}
	}
	return TrustedDevicePolicy{ttl: ttl, rotateAfter: rotateAfter}, nil
}

// TrustedDeviceTiming classifies only the supplied current original credential.
// ExpiresAt is its unchanged authoritative expiry. RotationDue becomes true at
// the exact selected age, but does not permit continued use or issue a successor.
// The native owner must claim and rotate atomically with zero predecessor overlap.
// A zero result is not an allowed-use decision.
type TrustedDeviceTiming struct {
	ExpiresAt   time.Time
	RotationDue bool
}

// Evaluate classifies an already-authorized stored original at a trusted now.
// originalIssuedAt must be that credential's actual original issuance, never its
// lookup or last-use time. The stored expiry must follow issuance and be no more
// than the selected TTL later; a shorter original expiry is preserved unchanged.
// Zero, malformed, future-issued and expired originals deny without a result;
// equality with expiry is expired and equality with the rotation age is due.
// Invalid policy returns InvalidInputError; all metadata/timeline denials return
// ForbiddenError, without disclosing any supplied value. No IO or mutation occurs.
//
// This calculation authenticates nothing. On every use the native caller must
// verify actual credential possession and current tenant/subject, legal status,
// factor, own issuing session and all authority bindings, revocation and risk.
// It must issue only after successful MFA and session rotation, and claim any
// later rotation in one authoritative transaction with no predecessor overlap.
// A timing result supplies no successor expiry policy or reusable authorization.
func (p TrustedDevicePolicy) Evaluate(now, originalIssuedAt time.Time, device TrustedDevice) (TrustedDeviceTiming, error) {
	if p.ttl == 0 || p.rotateAfter == 0 {
		return TrustedDeviceTiming{}, identity.InvalidInputError{Field: "trusted_device_policy"}
	}
	if _, err := NewTrustedDevice(device.ID, device.SubjectID, device.ExpiresAt, device.Version); err != nil {
		return TrustedDeviceTiming{}, identity.ForbiddenError{}
	}
	if !trustedDeviceTime(now) || !trustedDeviceTime(originalIssuedAt) || originalIssuedAt.After(now) {
		return TrustedDeviceTiming{}, identity.ForbiddenError{}
	}
	if !device.ExpiresAt.After(originalIssuedAt) || device.ExpiresAt.Sub(originalIssuedAt) > p.ttl || !now.Before(device.ExpiresAt) {
		return TrustedDeviceTiming{}, identity.ForbiddenError{}
	}
	return TrustedDeviceTiming{ExpiresAt: device.ExpiresAt, RotationDue: now.Sub(originalIssuedAt) >= p.rotateAfter}, nil
}

func trustedDeviceTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

// Format prevents diagnostics from disclosing stable device or subject IDs.
func (TrustedDevice) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.TrustedDevice(redacted)"))
}

// LogValue emits only a fixed marker; explicit authorized DTO encoding is separate.
func (TrustedDevice) LogValue() slog.Value {
	return slog.StringValue("mfa.TrustedDevice(redacted)")
}
