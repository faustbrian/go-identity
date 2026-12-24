package postgres

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const bearerAuthorizeEnvelope = "identity-session-bearer-authorization-v1"
const bearerAuthorizeScopeCaveat = "identity.session.bearer-issue.binding"

// Source is the existing canonical native record, not cookie or synchronizer
// bytes. Retaining it only inside the authenticated preparation envelope lets
// the issue owner recover every original authority, authentication and deadline
// without synthesizing a new observation. The signed digest binds the complete
// typed value, avoiding capability's 16-caveat/512-byte-value limits.
type bearerAuthorizeCapsule struct {
	Binding                        identity.CommandBinding
	Source                         string
	SourceOrigin, Audience, Origin string
	Transport                      session.BearerTransport
	LifetimeMicroseconds           int64
	BearerExpiresAt                time.Time
	Decision                       string
	IssuedAt, ExpiresAt            time.Time
}

func bearerAuthorizeIntent(source session.BearerIssuanceSourceSpec, policy string, revision uint64, origin string) (identity.RequestIntent, error) {
	spec, err := source.Session.Bindings()
	if err != nil {
		return identity.RequestIntent{}, err
	}
	wire, _, err := encodeRecord(source.Session)
	if err != nil {
		return identity.RequestIntent{}, err
	}
	digest := sha256.Sum256(wire)
	return identity.NewRequestIntent([]identity.FeatureField{
		transferTextField("session-bearer.source", spec.SessionID),
		{Name: "session-bearer.source-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: spec.Version}},
		transferTextField("session-bearer.source-record", base64.RawURLEncoding.EncodeToString(digest[:])),
		transferTextField("session-bearer.family", spec.FamilyID),
		{Name: "session-bearer.family-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: spec.FamilyVersion}},
		transferTextField("session-bearer.source-origin", origin), transferTextField("session-bearer.audience", source.Target.Audience()),
		transferTextField("session-bearer.origin", source.Target.Origin()), transferTextField("session-bearer.transport", string(source.Target.Transport())),
		{Name: "session-bearer.lifetime-us", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(source.Lifetime / time.Microsecond)}}, // #nosec G115 -- bearer lifetimes are validated to 1s..15m at issuance.
		transferTextField("session-bearer.policy", policy),
		{Name: "session-bearer.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: revision}},
	})
}

func newBearerAuthorizeCapsule(binding identity.CommandBinding, source session.BearerIssuanceSourceSpec, sourceOrigin string, now time.Time) (bearerAuthorizeCapsule, error) {
	deny := func() (bearerAuthorizeCapsule, error) { return bearerAuthorizeCapsule{}, identity.ForbiddenError{} }
	spec, err := source.Session.Bindings()
	if err != nil || spec.SessionID != binding.RecordID || spec.TenantID != binding.TenantID || spec.UserID != binding.UserID || stampedAhead(now, source.IssuedAt) || !now.Before(source.ExpiresAt) {
		return deny()
	}
	wire, _, err := encodeRecord(source.Session)
	if err != nil {
		return deny()
	}
	issued := now.UTC().Truncate(time.Second)
	expires := issued.Add(time.Minute)
	if source.ExpiresAt.Before(expires) {
		expires = source.ExpiresAt
	}
	bearerExpires := issued.Add(source.Lifetime)
	if source.BearerExpiresAt.Before(bearerExpires) {
		bearerExpires = source.BearerExpiresAt
	}
	if !now.Before(expires) || !now.Before(bearerExpires) {
		return deny()
	}
	// authorization.Decision has no identifier. This native decision commitment
	// binds the exact accepted permission scope and revision to the original
	// command; it does not pretend to be an upstream-issued decision token.
	decision, err := bearerAuthorizeDigest("identity-session-bearer-decision-v1", struct {
		Binding                                        identity.CommandBinding
		Action, Source, SourceOrigin, Origin, Audience string
		Transport                                      session.BearerTransport
		LifetimeMicroseconds                           int64
	}{binding, "session:bearer-issue", string(wire), sourceOrigin, source.Target.Origin(), source.Target.Audience(), source.Target.Transport(), int64(source.Lifetime / time.Microsecond)})
	if err != nil {
		return deny()
	}
	return bearerAuthorizeCapsule{Binding: binding, Source: string(wire), SourceOrigin: sourceOrigin, Audience: source.Target.Audience(), Origin: source.Target.Origin(),
		Transport: source.Target.Transport(), LifetimeMicroseconds: int64(source.Lifetime / time.Microsecond), BearerExpiresAt: bearerExpires, Decision: decision,
		IssuedAt: issued, ExpiresAt: expires}, nil
}

func bearerAuthorizeDigest(domain string, value any) (string, error) {
	frame, err := json.Marshal(value)
	if err != nil {
		return "", identity.ForbiddenError{}
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte(domain))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write(frame)
	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil)), nil
}

func (c bearerAuthorizeCapsule) payload(issuer string) (capability.Payload, error) {
	digest, err := bearerAuthorizeDigest(bearerAuthorizeEnvelope, c)
	if err != nil {
		return capability.Payload{}, err
	}
	return capability.Payload{Version: 1, Issuer: issuer, Audiences: []string{c.Audience}, Subject: string(c.Binding.UserID), Tenant: string(c.Binding.TenantID),
		Resource: c.Binding.RecordID, Operation: session.BearerIssuanceCapabilityPurpose, IssuedAt: c.IssuedAt, NotBefore: c.IssuedAt, ExpiresAt: c.ExpiresAt,
		MaxUses: 1, Caveats: map[string]string{bearerAuthorizeScopeCaveat: digest}}, nil
}
