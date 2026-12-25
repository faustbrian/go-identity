package mfapostgres

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	database "github.com/faustbrian/go-postgres"
)

// SecurityKeyFactorMetadata is the account's one confirmed security key and
// the original continuation it was read under. It is not assertion proof or
// a current authorization lease: native assertion must fence the factor, its
// credential, the account factor generation and the original child scope in
// protected Work.
type SecurityKeyFactorMetadata struct {
	TenantID     identity.TenantID
	UserID       identity.UserID
	FactorID     string
	CredentialID []byte
	RPID         string
	UserHandle   []byte
	// EnrollmentVersion is the confirmed factor row's version and
	// CredentialVersion the protocol credential's current version.
	EnrollmentVersion      uint64
	CredentialVersion      uint64
	FactorAuthorityVersion uint64
	ContinuationID         mfa.ContinuationID
	ContinuationVersion    uint64
	ScopeDigest            [32]byte
}

// Format redacts the factor and credential correlation.
func (SecurityKeyFactorMetadata) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyFactorMetadata(redacted)"))
}

// MarshalJSON rejects implicit metadata export.
func (SecurityKeyFactorMetadata) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit metadata export.
func (SecurityKeyFactorMetadata) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// SecurityKeyFactorReader borrows the primary pool and the current
// continuation reader. It owns no transaction, cache or background work and
// is safe for concurrent reads.
type SecurityKeyFactorReader struct{ continuation *ContinuationReader }

// NewSecurityKeyFactorReader freezes a bounded, at most five-second shared
// read budget without IO. Missing security-key storage is unavailable, never
// known-empty MFA.
func NewSecurityKeyFactorReader(pool *database.Pool, maximum time.Duration) (*SecurityKeyFactorReader, error) {
	continuation, err := NewContinuationReader(pool, maximum)
	if err != nil {
		return nil, err
	}
	return &SecurityKeyFactorReader{continuation: continuation}, nil
}

// ReadAssertion resolves the account's one confirmed security key only under
// an actual live child explicitly permitting security-key. A missing,
// pending, ambiguous or foreign key, an inactive user, an exhausted or
// expired child and a stale factor generation deny. This does not
// authenticate browser possession, create a challenge, charge attempts or
// renew the original primary or child time. Protected native use must repeat
// the complete fence. Earlier ctx deadlines win; no retries are performed.
func (r *SecurityKeyFactorReader) ReadAssertion(ctx context.Context, grant capability.Grant, issuer string) (SecurityKeyFactorMetadata, error) {
	if ctx == nil || r == nil || r.continuation == nil {
		return SecurityKeyFactorMetadata{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return SecurityKeyFactorMetadata{}, err
	}
	ctx, stop := context.WithTimeout(ctx, r.continuation.maximumDuration)
	defer stop()
	c, err := r.continuation.Read(ctx, grant, issuer)
	if err != nil {
		return SecurityKeyFactorMetadata{}, err
	}
	s, err := c.Bindings()
	if err != nil || !slices.Contains(s.AllowedMethods, "security-key") {
		return SecurityKeyFactorMetadata{}, identity.ForbiddenError{}
	}
	digest, err := c.ScopeDigest()
	if err != nil {
		return SecurityKeyFactorMetadata{}, err
	}
	rows, err := r.continuation.pool.Raw().Query(ctx, securityKeyAssertionFactorSQL, string(s.TenantID), string(s.SubjectID), strconv.FormatUint(s.FactorVersion, 10), string(s.ID), digest[:], strconv.FormatUint(s.Version, 10))
	if err != nil {
		return SecurityKeyFactorMetadata{}, securityKeyReadError(ctx)
	}
	defer rows.Close()
	out := SecurityKeyFactorMetadata{TenantID: s.TenantID, UserID: identity.UserID(s.SubjectID), FactorAuthorityVersion: s.FactorVersion, ContinuationID: s.ID, ContinuationVersion: s.Version, ScopeDigest: digest}
	found := 0
	var enrollment, credential string
	for rows.Next() {
		found++
		if found > 1 || rows.Scan(&out.FactorID, &out.CredentialID, &out.RPID, &out.UserHandle, &enrollment, &credential) != nil {
			return SecurityKeyFactorMetadata{}, identity.ForbiddenError{}
		}
	}
	if err := rows.Err(); err != nil {
		return SecurityKeyFactorMetadata{}, securityKeyReadError(ctx)
	}
	if _, err := identity.ParseCommandID(out.FactorID); found != 1 || err != nil || len(out.CredentialID) == 0 || len(out.CredentialID) > 1023 || out.RPID == "" || len(out.UserHandle) != 32 {
		return SecurityKeyFactorMetadata{}, identity.ForbiddenError{}
	}
	if out.EnrollmentVersion, err = strconv.ParseUint(enrollment, 10, 64); err != nil || out.EnrollmentVersion == 0 {
		return SecurityKeyFactorMetadata{}, identity.ForbiddenError{}
	}
	if out.CredentialVersion, err = strconv.ParseUint(credential, 10, 64); err != nil || out.CredentialVersion == 0 {
		return SecurityKeyFactorMetadata{}, identity.ForbiddenError{}
	}
	out.CredentialID, out.UserHandle = bytes.Clone(out.CredentialID), bytes.Clone(out.UserHandle)
	return out, identity.CallerCause(ctx)
}

func securityKeyReadError(ctx context.Context) error {
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	return identity.UnavailableError{}
}

// The account's confirmed key, its enrollment protocol scope, the current
// factor generation and the live child it is read under. At most two rows
// are read so an ambiguous account is refused rather than truncated.
const securityKeyAssertionFactorSQL = `SELECT f.factor_id,f.credential_id,e.rp_id,e.user_handle,f.row_version::text,w.version::text
FROM identity_mfa.security_key_factors f
JOIN identity_mfa.security_key_enrollments e ON e.tenant_id=f.tenant_id AND e.user_id=f.user_id AND e.factor_id=f.factor_id
JOIN webauthn.credentials w ON w.tenant_id=f.tenant_id AND w.user_id=f.user_id AND w.credential_id=f.credential_id AND w.rp_id=e.rp_id
JOIN identity_mfa.factor_authorities a ON a.tenant_id=f.tenant_id AND a.user_id=f.user_id
JOIN identity_mfa.continuations c ON c.tenant_id=f.tenant_id AND c.user_id=f.user_id
JOIN identity.users u ON u.tenant_id=f.tenant_id AND u.user_id=f.user_id
WHERE f.tenant_id=$1 AND f.user_id=$2 AND u.status='active'
AND a.version=$3::numeric AND a.active_factors BETWEEN 1 AND 64
AND c.continuation_id=$4 AND c.scope_digest=$5 AND c.version=$6::numeric
AND c.state IN(1,2) AND c.attempts_remaining>0 AND c.expires_at>clock_timestamp()
ORDER BY f.factor_id LIMIT 2`
