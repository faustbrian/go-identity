package reference

import (
	"encoding/json"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// This explicit transient projection follows the complete Session contract at
// public session 3b6fb663e793: Bindings plus all separately exposed projections.
// Proof here is authentication/v3's NON-SECRET historical caller projection;
// lookup/CSRF/scope digests are non-bearer structural facts, never raw tokens,
// codes, keys or proof custody. No part of this projection enters the backend:
// go-cache.KeySpace hashes its JSON framing and retains only a digest key.
// Re-audit completeness when updating the session dependency; do not silently
// drop a newly exposed fact. Unrepresentable sources must remain uncached.
type sessionEnrichmentSnapshotIdentity struct {
	SessionID, FamilyID, TenantID, UserID, Audience string
	Version, FamilyVersion                          uint64
	Remember                                        session.RememberPolicySpec
	Authority                                       session.AuthoritySnapshotSpec
	Lookup                                          session.TokenDigest
	Authentication                                  session.AuthenticationMetadata
	IssuedAt, LastActivityAt                        time.Time
	CSRF                                            *session.CSRFStateSpec
	OTP                                             *session.OTPAuthenticationSpec
	MagicLink                                       *session.MagicLinkAuthenticationSpec
	MFA                                             *session.MFAAuthenticationSpec
	TrustedDevice                                   *session.TrustedDeviceAuthenticationSpec
	Continuation                                    *session.CredentialContinuationSpec
	Schema                                          sessionEnrichmentSnapshotSchemaKey
	SnapshotRevision                                uint64
	Inputs                                          []sessionEnrichmentSnapshotInputKey
}

// Named transient scalar projections make the intentionally selected encoding
// explicit without enabling implicit JSON export on the public display types.
type sessionEnrichmentSnapshotSchemaKey session.EnrichmentSchema
type sessionEnrichmentSnapshotInputKey session.EnrichmentInputField

func (p *SessionEnrichmentSnapshotProfile) storageKey(source session.Session, schema session.EnrichmentSchema, snapshot session.EnrichmentSnapshot) (string, bool) {
	identity, ok := sessionEnrichmentSnapshotSourceIdentity(source, schema, snapshot)
	if !ok {
		return "", false
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return "", false
	}
	key, err := p.keys.Key(string(encoded))
	return key, err == nil
}

func sessionEnrichmentSnapshotSourceIdentity(source session.Session, schema session.EnrichmentSchema, snapshot session.EnrichmentSnapshot) (sessionEnrichmentSnapshotIdentity, bool) {
	var key sessionEnrichmentSnapshotIdentity
	base, err := source.Bindings()
	if err != nil || snapshot.Revision() == 0 {
		return key, false
	}
	key.Remember, err = base.Remember.Bindings()
	if err != nil {
		return key, false
	}
	key.Authority, err = base.Authority.Bindings()
	if err != nil {
		return key, false
	}
	key.SessionID = base.SessionID
	key.FamilyID = base.FamilyID
	key.TenantID = string(base.TenantID)
	key.UserID = string(base.UserID)
	key.Audience = base.Audience
	key.Version = base.Version
	key.FamilyVersion = base.FamilyVersion
	key.Lookup = base.Lookup
	key.Authentication = base.Authentication
	key.IssuedAt = base.IssuedAt
	key.LastActivityAt = base.LastActivityAt
	if state := source.CSRFState(); state != (session.CSRFState{}) {
		spec, err := state.Bindings()
		if err != nil {
			return key, false
		}
		key.CSRF = &spec
	}
	if state := source.OTPAuthentication(); state != (session.OTPAuthentication{}) {
		spec, err := state.Bindings()
		if err != nil {
			return key, false
		}
		key.OTP = &spec
	}
	if state := source.MagicLinkAuthentication(); state != (session.MagicLinkAuthentication{}) {
		spec, err := state.Bindings()
		if err != nil {
			return key, false
		}
		key.MagicLink = &spec
	}
	if state := source.MFAAuthentication(); state != (session.MFAAuthentication{}) {
		spec, err := state.Bindings()
		if err != nil {
			return key, false
		}
		key.MFA = &spec
	}
	if state := source.TrustedDeviceAuthentication(); state != (session.TrustedDeviceAuthentication{}) {
		spec, err := state.Bindings()
		if err != nil {
			return key, false
		}
		key.TrustedDevice = &spec
	}
	if spec, present := source.CredentialContinuation(); present {
		key.Continuation = &spec
	}
	key.Schema = sessionEnrichmentSnapshotSchemaKey(schema)
	key.SnapshotRevision = snapshot.Revision()
	for _, field := range snapshot.Fields() {
		key.Inputs = append(key.Inputs, sessionEnrichmentSnapshotInputKey(field))
	}
	return key, key.portableTimes()
}

func (key sessionEnrichmentSnapshotIdentity) portableTimes() bool {
	times := []time.Time{key.IssuedAt, key.LastActivityAt, key.Authentication.AnonymousAt, key.Authentication.Proof.IssuedAt, key.Authentication.Proof.ExpiresAt}
	if key.OTP != nil {
		times = append(times, key.OTP.AuthenticatedAt, key.OTP.ValidUntil)
	}
	if key.MagicLink != nil {
		times = append(times, key.MagicLink.AuthenticatedAt, key.MagicLink.ValidUntil)
	}
	if key.MFA != nil {
		times = append(times, key.MFA.VerifiedAt, key.MFA.ValidUntil)
	}
	if key.TrustedDevice != nil {
		times = append(times, key.TrustedDevice.CheckedAt, key.TrustedDevice.ValidUntil)
	}
	for _, value := range times {
		// JSON drops monotonic readings and location identity. Never normalize a
		// callback-visible source distinction into a key: bypass retention instead.
		if value != value.UTC().Round(0) {
			return false
		}
	}
	return true
}
