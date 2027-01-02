package mfapostgres

import (
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	webauthn "github.com/faustbrian/go-webauthn"
)

// SecurityKeyEnrollmentPreparation is trusted original pending-factor intent,
// not a client permission or protocol proof. FactorID is distinct from the
// creation command; AuthorityVersion is the known current factor generation.
// CreatedAt is the original database clock at microsecond precision. TTL uses
// the existing native pending-enrollment bounds, one second to fifteen minutes.
// It does not replace the independently shorter WebAuthn ceremony deadline.
type SecurityKeyEnrollmentPreparation struct {
	FactorID         string
	AuthorityVersion uint64
	CreatedAt        time.Time
	TTL              time.Duration
}

// PendingSecurityKeyMetadata retains the original identified registration and
// independent pending-factor scope. RPVersion describes enrollment policy,
// never a current RP-authority lease. UserHandle is an owned 32-byte projection.
// This is neither a cryptographic credential nor a confirmed factor. Native
// primary, CSRF, policy, protocol persistence and final confirmation remain
// mandatory; a primary passkey cannot become a factor merely by copying fields.
type PendingSecurityKeyMetadata struct {
	TenantID             identity.TenantID
	UserID               identity.UserID
	FactorID             string
	CreationCommandID    identity.CommandID
	AuthorityVersion     uint64
	RPID, Origin         string
	RPVersion            uint64
	UserHandle           []byte
	CreatedAt, ExpiresAt time.Time
}

type securityKeyPendingEnrollment struct {
	metadata PendingSecurityKeyMetadata
	creation webauthn.CeremonyCreation
}

// PreparedSecurityKeyEnrollment retains one genuine root creation and immutable
// pending metadata. It grants no primary admission, generation, registration,
// activation, transaction or session authority. Zero denies. Copies share
// immutable state and support concurrent reads; returned projections are owned.
type PreparedSecurityKeyEnrollment struct{ state *securityKeyPendingEnrollment }

// NewPreparedSecurityKeyEnrollment selects a genuine non-resident-required
// registration creation from the public WebAuthn owner. An assertion or
// resident-required primary passkey input denies. Only factor-specific intrinsic
// bounds are checked here; no signature engine, entropy, clock, IO or callback
// runs. The native owner must retain the original protocol participant and bind
// every field before protected primary admission and coordinated persistence.
func NewPreparedSecurityKeyEnrollment(input webauthn.CeremonyCreation, r SecurityKeyEnrollmentPreparation) (PreparedSecurityKeyEnrollment, error) {
	intent, err := input.Intent()
	if err != nil || intent.Kind != "create" || intent.ResidentKeyRequired || len(intent.UserHandle) != 32 ||
		intent.Context.UserID == "" || string(intent.Context.ActorID) != string(intent.Context.UserID) || intent.Context.AnonymousFlowID != "" {
		return PreparedSecurityKeyEnrollment{}, invalidAuthority()
	}
	if _, err := identity.ParseCommandID(r.FactorID); err != nil || r.FactorID == string(intent.Context.CommandID) {
		return PreparedSecurityKeyEnrollment{}, invalidAuthority()
	}
	expires := r.CreatedAt.Add(r.TTL)
	if r.AuthorityVersion == 0 || r.AuthorityVersion == math.MaxUint64 || r.CreatedAt.IsZero() ||
		r.CreatedAt.UTC().Year() < 1 || r.CreatedAt.UTC().Year() > 9999 || r.CreatedAt.Nanosecond()%1000 != 0 ||
		r.TTL < time.Second || r.TTL > 15*time.Minute || r.TTL%time.Microsecond != 0 || expires.UTC().Year() > 9999 {
		return PreparedSecurityKeyEnrollment{}, invalidAuthority()
	}
	metadata := PendingSecurityKeyMetadata{
		TenantID: intent.Context.TenantID, UserID: intent.Context.UserID, FactorID: strings.Clone(r.FactorID),
		CreationCommandID: intent.Context.CommandID, AuthorityVersion: r.AuthorityVersion,
		RPID: strings.Clone(intent.RPID), Origin: strings.Clone(intent.Origin), RPVersion: intent.RPVersion,
		UserHandle: slices.Clone(intent.UserHandle), CreatedAt: r.CreatedAt.UTC().Round(0), ExpiresAt: expires.UTC().Round(0),
	}
	return PreparedSecurityKeyEnrollment{state: &securityKeyPendingEnrollment{metadata: metadata, creation: input}}, nil
}

// Metadata returns an owned historical projection. It certifies neither
// persistence nor current primary/factor/RP authority and cannot activate a key.
func (p PreparedSecurityKeyEnrollment) Metadata() (PendingSecurityKeyMetadata, error) {
	if p.state == nil {
		return PendingSecurityKeyMetadata{}, invalidAuthority()
	}
	m := p.state.metadata
	m.UserHandle = slices.Clone(m.UserHandle)
	return m, nil
}

// Fields returns exact static non-secret pending-factor intent, not the
// protocol owner's verified digest or proof. Original generated instants remain
// retained preparation; TTL cannot be renewed by retry. The native owner must
// append the actual WebAuthn participant's Fields to this same command and
// independently fence original primary/browser/policy and current factor state.
func (p PreparedSecurityKeyEnrollment) Fields() ([]identity.FeatureField, error) {
	m, err := p.Metadata()
	if err != nil {
		return nil, err
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	// A non-positive enrollment span would wrap in the unsigned field; it is
	// never produced by a valid writer, so it fails closed.
	ttl := m.ExpiresAt.Sub(m.CreatedAt)
	if ttl <= 0 {
		return nil, invalidAuthority()
	}
	return []identity.FeatureField{
		text("factor.id", m.FactorID), text("factor.method", "security-key"),
		text("factor.security-key.creation-command", string(m.CreationCommandID)),
		text("factor.security-key.rp-id", m.RPID), text("factor.security-key.origin", m.Origin),
		number("factor.security-key.rp-version", m.RPVersion), number("factor.authority-version", m.AuthorityVersion),
		number("factor.enrollment-ttl-nanos", uint64(ttl)),
		{Name: "factor.enrollment-created-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: m.CreatedAt}},
		{Name: "factor.enrollment-expires-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: m.ExpiresAt}},
		{Name: "factor.security-key.user-handle", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(m.UserHandle)}},
	}, nil
}

// Format hides original protocol and correlated factor metadata.
func (PreparedSecurityKeyEnrollment) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.PreparedSecurityKeyEnrollment(redacted)"))
}

// MarshalJSON denies implicit protocol and pending-factor export.
func (PreparedSecurityKeyEnrollment) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText denies implicit correlated-metadata export.
func (PreparedSecurityKeyEnrollment) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// LogValue redacts original pending-factor custody in structured logs.
func (PreparedSecurityKeyEnrollment) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.PreparedSecurityKeyEnrollment(redacted)")
}

// Format redacts user/RP/factor correlation, including the user handle.
func (PendingSecurityKeyMetadata) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.PendingSecurityKeyMetadata(redacted)"))
}

// MarshalJSON denies implicit correlated-metadata export.
func (PendingSecurityKeyMetadata) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText denies implicit correlated-metadata export.
func (PendingSecurityKeyMetadata) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// LogValue redacts original pending metadata in structured logs.
func (PendingSecurityKeyMetadata) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.PendingSecurityKeyMetadata(redacted)")
}
