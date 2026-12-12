package reference

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"unicode"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// MFATrustedDeviceUseRequest borrows an original password continuation, its
// original browser and one remembered-device credential. Trusted transport
// supplies Caller, tenant, origin and network; none is an authentication proof.
// No prospective session, user selector, risk decision or fresh factor is
// accepted. Keep borrowed custody immutable throughout the bounded call.
type MFATrustedDeviceUseRequest struct {
	TenantID                  identity.TenantID
	CommandID                 identity.CommandID
	ContinuationID            mfa.ContinuationID
	PreAuthID                 identity.PreAuthTransactionID
	Proof                     capability.Proof
	Cookie                    auth.BearerCredential
	Caller                    authorization.DecisionContext
	Origin, Callback, Network string
	DeviceToken               session.Token
}

// Validate checks bounded structure without IO, primary authentication, device
// acceptance, counter charges or authority. The native owners repeat current
// browser, password, risk, factor and device checks in the sole transaction.
func (r MFATrustedDeviceUseRequest) Validate() error {
	bad := invalidTrustedDeviceUse()
	if _, err := identity.ParseIdentifierID(string(r.TenantID)); err != nil {
		return bad
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return bad
	}
	if _, err := identity.ParseCommandID(string(r.ContinuationID)); err != nil {
		return bad
	}
	if _, err := identity.ParsePreAuthTransactionID(string(r.PreAuthID)); err != nil {
		return bad
	}
	if r.CommandID == identity.CommandID(r.ContinuationID) || r.Proof.ValidateBounds(32, 4096) != nil || r.DeviceToken == (session.Token{}) {
		return bad
	}
	if _, err := session.ParseToken(r.Cookie.Token()); err != nil {
		return bad
	}
	c := r.Caller.Request
	if r.Caller.Validate() != nil || c.Tenant != authorization.TenantID(r.TenantID) || c.Action != "identity.mfa.trusted-device-use" || r.Caller.PolicyRevision == 0 || !trustedDeviceUseText(string(c.Subject.ID), 128) || c.Resource.Type != "identity.mfa-continuation" || c.Resource.ID != authorization.ResourceID(r.ContinuationID) {
		return bad
	}
	switch c.Subject.Kind {
	case authorization.SubjectUser, authorization.SubjectAPIKey, authorization.SubjectServiceAccount:
	default:
		return bad
	}
	if !trustedDeviceUseURL(r.Origin, true) || !trustedDeviceUseURL(r.Callback, false) || len(r.Network) > 255 || net.ParseIP(r.Network) == nil {
		return bad
	}
	return nil
}

func trustedDeviceUseText(s string, maximum int) bool {
	if s == "" || len(s) > maximum || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func trustedDeviceUseURL(s string, origin bool) bool {
	if s == "" || len(s) > 2048 || strings.ContainsAny(s, "#\\") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	return !origin || u.Path == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery
}

// MFATrustedDeviceUseResult separates the durable outcome from original-only
// session, synchronizer and due rotated-device delivery. A remembered device
// never creates fresh MFA or reauthentication assurance. Replays, recovery,
// cancellation, delivery errors and unknown commits reveal no credentials.
type MFATrustedDeviceUseResult struct {
	Outcome       identity.CommitOutcome
	Session       session.IssueResult
	CSRFToken     session.CSRFToken
	TrustedDevice mfa.TrustedDeviceCredential
}

// MFATrustedDeviceUseService is the explicitly selected direct-Go password
// continuation completion owner. Recovery is proof/browser/device-free and
// observes only the original command, never generating or delivering again.
type MFATrustedDeviceUseService interface {
	TrustedDeviceUse(context.Context, MFATrustedDeviceUseRequest) (MFATrustedDeviceUseResult, error)
	RecoverTrustedDeviceUse(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (MFATrustedDeviceUseResult, error)
}

func invalidTrustedDeviceUse() error {
	return identity.InvalidInputError{Field: "reference_mfa_trusted_device_use"}
}

// Format redacts original proof, browser and device custody.
func (MFATrustedDeviceUseRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.MFATrustedDeviceUseRequest(redacted)"))
}

// MarshalJSON denies implicit borrowed credential disclosure.
func (MFATrustedDeviceUseRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit borrowed credential disclosure.
func (MFATrustedDeviceUseRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue redacts original credential and correlated request metadata.
func (MFATrustedDeviceUseRequest) LogValue() slog.Value {
	return slog.StringValue("reference.MFATrustedDeviceUseRequest(redacted)")
}

// Format redacts reveal-once completion custody.
func (MFATrustedDeviceUseResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.MFATrustedDeviceUseResult(redacted)"))
}

// MarshalJSON denies implicit reveal-once credential disclosure.
func (MFATrustedDeviceUseResult) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }

// MarshalText denies implicit reveal-once credential disclosure.
func (MFATrustedDeviceUseResult) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

// LogValue redacts completion and credential custody.
func (MFATrustedDeviceUseResult) LogValue() slog.Value {
	return slog.StringValue("reference.MFATrustedDeviceUseResult(redacted)")
}
