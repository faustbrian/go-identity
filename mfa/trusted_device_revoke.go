package mfa

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TrustedDeviceRevokeRequest borrows an actual authenticated session,
// synchronizer and original fresh active-factor proof for self revocation.
// CommandID is required and remains unchanged across retry and recovery; this
// operation does not derive it from an HTTP idempotency key. DeviceID selects
// exactly one owned device. Empty explicitly selects all devices of the same
// authenticated subject in TenantID, as declared by the catalogue operation.
// No subject override, factor substitution or login continuation is accepted.
//
// Caller, TenantID, Origin and Network require trusted transport provenance.
// The native owner must authenticate original signed proof issuance and its
// exact source session/version, current factor and authority generations,
// recent primary authentication, policy and risk. Proof consumption, device
// invalidation, propagation and audit must commit atomically. Structural
// validation grants no authority; inputs remain immutable during the call.
type TrustedDeviceRevokeRequest struct {
	TenantID    identity.TenantID
	CommandID   identity.CommandID
	DeviceID    TrustedDeviceID
	FactorProof auth.Proof
	Session     bearerauth.BearerCredential
	CSRFToken   session.CSRFToken
	Caller      authorization.DecisionContext
	Origin      string
	Network     string
}

// Validate checks intrinsic bounds and exact same-tenant self/action bindings.
// It performs no IO, clock read, signature check, proof use or device lookup.
// Original structurally valid evidence can remain intact after its deadline;
// only the native owner can establish current eligibility and fresh custody.
// Cookie Origin and synchronizer matching remain mandatory native checks.
func (r TrustedDeviceRevokeRequest) Validate() error {
	bad := func() error { return identity.InvalidInputError{Field: "mfa_trusted_device_revoke"} }
	if _, err := identity.ParseIdentifierID(string(r.TenantID)); err != nil {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return bad()
	}
	if r.DeviceID != "" {
		if _, err := identity.ParseCommandID(string(r.DeviceID)); err != nil {
			return bad()
		}
	}
	p := r.FactorProof
	if _, err := auth.NewProof(auth.ProofSpec(p)); err != nil || p.Purpose != "identity.mfa.trusted-device-revoke" || !eligibleFreshFactorProof(p) {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(p.ID)); err != nil || string(p.ID) == string(r.CommandID) {
		return bad()
	}
	request := r.Caller.Request
	if r.Caller.Validate() != nil || r.Caller.PolicyRevision == 0 || request.Tenant != authorization.TenantID(r.TenantID) || request.Subject.Kind != authorization.SubjectUser || request.Action != "identity.mfa.trusted-device-revoke" || request.Resource.Type != "identity.user" || request.Resource.ID != authorization.ResourceID(request.Subject.ID) || p.Tenant != string(r.TenantID) || p.Subject != string(request.Subject.ID) {
		return bad()
	}
	if _, err := identity.ParseIdentifierID(string(request.Subject.ID)); err != nil {
		return bad()
	}
	if _, err := session.ParseToken(r.Session.Token()); err != nil || r.CSRFToken == (session.CSRFToken{}) {
		return bad()
	}
	origin, err := url.Parse(r.Origin)
	if err != nil || len(r.Origin) > 2048 || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.Opaque != "" || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.RawFragment != "" || origin.String() != r.Origin {
		return bad()
	}
	if len(r.Network) > 255 || net.ParseIP(r.Network) == nil {
		return bad()
	}
	return nil
}

// TrustedDeviceRevocationResult is a bounded historical observation, not proof
// of current authority or permission to revoke a session. Propagation reports
// only the device authority invalidation actually observed by its native owner;
// device revocation does not imply any additional session revocation.
//
// The catalogue declares a count bound of 0..100 but excludes zero as a valid
// completed count. A committed result therefore discloses 1..100; a known no-op
// is NotCommitted with zero. Other outcomes withhold the count as zero, which
// is not evidence that an ambiguous operation changed no devices.
type TrustedDeviceRevocationResult struct {
	Outcome      identity.CommitOutcome
	RevokedCount uint32
	Propagation  session.RevocationResult
}

// Validate requires a closed outcome, consistent typed propagation and the
// outcome's exact count-presence rule. It authenticates no receipt or commit.
func (r TrustedDeviceRevocationResult) Validate() error {
	bad := func() error { return identity.InvalidInputError{Field: "mfa_trusted_device_revocation_result"} }
	propagation, err := r.Propagation.Bindings()
	if err != nil || propagation.Outcome != r.Outcome {
		return bad()
	}
	switch r.Outcome {
	case identity.CommitOutcomeCommitted:
		if r.RevokedCount < 1 || r.RevokedCount > 100 {
			return bad()
		}
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
		if r.RevokedCount != 0 {
			return bad()
		}
	default:
		return bad()
	}
	return nil
}

// TrustedDeviceRevokeResult retains the exact original command and classified
// outcome together with typed propagation. It issues no credential, proof or
// session. An unknown outcome is not rollback; retry and recovery must keep
// CommandID and the original target instead of allocating another command.
type TrustedDeviceRevokeResult struct {
	CommandID  identity.CommandID
	Outcome    identity.CommitOutcome
	Revocation TrustedDeviceRevocationResult
}

// Validate checks exact original-command and outcome consistency across both
// result layers and the session-owned propagation observation. Native owners
// must establish the actual durable outcome before constructing this DTO.
func (r TrustedDeviceRevokeResult) Validate() error {
	bad := func() error { return identity.InvalidInputError{Field: "mfa_trusted_device_revoke_result"} }
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return bad()
	}
	if r.Revocation.Validate() != nil || r.Revocation.Outcome != r.Outcome {
		return bad()
	}
	propagation, err := r.Revocation.Propagation.Bindings()
	if err != nil || propagation.CommandID != r.CommandID {
		return bad()
	}
	return nil
}

// TrustedDeviceRevocationService owns explicit one/all self revocation and
// credential-free outcome recovery. Implementations must authenticate and fence
// the actual session, synchronizer, exact original active-factor proof, device
// ownership and current policy/risk in the same authoritative mutation. Proof
// consumption, device invalidation, propagation and audit are atomic; installing
// this public port alone enables no native, HTTP or login profile.
//
// Calls honor ctx and are safe for concurrent use with immutable inputs.
// Recovery authenticates current access to the original command scope without
// reusing factor proof or generating a replacement command or credential.
type TrustedDeviceRevocationService interface {
	TrustedDeviceRevoke(context.Context, TrustedDeviceRevokeRequest) (TrustedDeviceRevokeResult, error)
	RecoverTrustedDeviceRevoke(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (TrustedDeviceRevokeResult, error)
}

// Format prevents diagnostics from traversing borrowed credentials or scope.
func (TrustedDeviceRevokeRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.TrustedDeviceRevokeRequest(redacted)"))
}

// MarshalJSON rejects implicit credential and original-command export.
func (TrustedDeviceRevokeRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText rejects implicit text and map-key credential export.
func (TrustedDeviceRevokeRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue exposes only the fixed redaction marker.
func (TrustedDeviceRevokeRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.TrustedDeviceRevokeRequest(redacted)")
}
