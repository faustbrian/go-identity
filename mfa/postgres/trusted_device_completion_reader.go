package mfapostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// TrustedDeviceCompletionMetadata is a prospective-session projection only.
// It contains no token, grant, factor proof or permission to suppress step-up.
// Mutable facts must all be reauthenticated under Lock in the protected Work.
type TrustedDeviceCompletionMetadata struct {
	Device                                    mfa.TrustedDevice
	LookupKeyVersion                          uint32
	FactorID                                  string
	EnrollmentVersion, FactorAuthorityVersion uint64
	OriginCommandID                           identity.CommandID
	IssuedAt                                  time.Time
}

// ReadTrustedDeviceCompletion borrows a primary pool for one bounded lookup of
// an original credential in the configured retained key ring. Tenant and user
// must come from the verified native password continuation, never a transport
// selector. Every key produces a scoped HMAC point lookup; at most 16 keys and
// two matching rows are inspected. Ambiguous credentials fail closed. No locks,
// consumption, risk evaluation, time renewal or credential generation occurs.
func (e *TrustedDeviceCompletion) ReadTrustedDeviceCompletion(ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, token session.Token) (TrustedDeviceCompletionMetadata, error) {
	if ctx == nil {
		return TrustedDeviceCompletionMetadata{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return TrustedDeviceCompletionMetadata{}, err
	}
	if e == nil || pool == nil || pool.Raw() == nil {
		return TrustedDeviceCompletionMetadata{}, invalidAuthority()
	}
	statement, args, err := e.completionLookup(tenant, user, token)
	if err != nil {
		return TrustedDeviceCompletionMetadata{}, err
	}
	bounded, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	rows, err := pool.Raw().Query(bounded, statement, args...)
	if err != nil {
		return TrustedDeviceCompletionMetadata{}, attemptStoreError(bounded, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return TrustedDeviceCompletionMetadata{}, attemptStoreError(bounded, rows.Err())
		}
		return TrustedDeviceCompletionMetadata{}, identity.ForbiddenError{}
	}
	var id, version, enrollment, factorVersion string
	var key int64
	var origin []byte
	var expiry, now time.Time
	var out TrustedDeviceCompletionMetadata
	err = rows.Scan(&id, &version, &key, &out.FactorID, &enrollment, &factorVersion, &origin, &out.IssuedAt, &expiry, &now)
	if err != nil {
		return TrustedDeviceCompletionMetadata{}, attemptStoreError(bounded, err)
	}
	if rows.Next() {
		return TrustedDeviceCompletionMetadata{}, identity.ForbiddenError{}
	}
	if err := rows.Err(); err != nil {
		return TrustedDeviceCompletionMetadata{}, attemptStoreError(bounded, err)
	}
	deviceVersion, ve := strconv.ParseUint(version, 10, 64)
	out.EnrollmentVersion, err = strconv.ParseUint(enrollment, 10, 64)
	if ve != nil || err != nil || key <= 0 || key > 1<<32-1 || len(origin) != 16 || out.EnrollmentVersion == 0 {
		return TrustedDeviceCompletionMetadata{}, identity.UnavailableError{}
	}
	out.FactorAuthorityVersion, err = strconv.ParseUint(factorVersion, 10, 64)
	if err != nil || out.FactorAuthorityVersion == 0 {
		return TrustedDeviceCompletionMetadata{}, identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(out.FactorID); err != nil {
		return TrustedDeviceCompletionMetadata{}, identity.UnavailableError{}
	}
	out.OriginCommandID, err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(origin))
	if err != nil {
		return TrustedDeviceCompletionMetadata{}, identity.UnavailableError{}
	}
	out.Device, err = mfa.NewTrustedDevice(mfa.TrustedDeviceID(id), identity.SubjectID(user), expiry, deviceVersion)
	if err != nil || e.config.LookupKeys[uint32(key)] == (session.TrustedDeviceLookupKey{}) {
		return TrustedDeviceCompletionMetadata{}, identity.UnavailableError{}
	}
	if _, err := evaluateTrustedDeviceAt(e.config.Policy, now, out.IssuedAt, out.Device); err != nil {
		return TrustedDeviceCompletionMetadata{}, err
	}
	out.LookupKeyVersion = uint32(key)
	if err := identity.CallerCause(bounded); err != nil {
		return TrustedDeviceCompletionMetadata{}, err
	}
	return out, nil
}

func (e *TrustedDeviceCompletion) completionLookup(tenant identity.TenantID, user identity.UserID, token session.Token) (string, []any, error) {
	if e == nil || len(e.config.LookupKeys) == 0 || len(e.config.LookupKeys) > 16 {
		return "", nil, invalidAuthority()
	}
	versions := make([]uint32, 0, len(e.config.LookupKeys))
	for version := range e.config.LookupKeys {
		versions = append(versions, version)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	args := []any{e.config.Deployment, string(tenant), string(user), e.config.SessionSchema}
	values := make([]string, len(versions))
	for i, version := range versions {
		lookup, err := token.DigestForTrustedDevice(e.config.LookupKeys[version], session.TrustedDeviceLookupScope{Deployment: e.config.Deployment, TenantID: tenant, UserID: user})
		actualVersion, sum := lookup.Bindings()
		if err != nil || actualVersion != version {
			return "", nil, identity.ForbiddenError{}
		}
		values[i] = fmt.Sprintf("($%d::bigint,$%d::bytea)", 5+2*i, 6+2*i)
		args = append(args, int64(version), append([]byte(nil), sum[:]...))
	}
	return strings.ReplaceAll(trustedDeviceCompletionReadSQL, "@lookups@", strings.Join(values, ",")), args, nil
}

// Keep each full digest lookup separate from active-state eligibility. Otherwise
// sparse active rows can make the planner replace exact credential lookup with
// an active-user scan and apply the digest only as a later filter. OFFSET 0
// retains this parameterized boundary without changing planner settings. The
// materialized stage also prevents an outer factor join from repeating every
// retained-key probe; its at-most-16 candidates are computed only once.
const trustedDeviceCompletionReadSQL = `WITH lookup(digest_version,digest) AS (VALUES @lookups@),
candidates AS MATERIALIZED (
 SELECT candidate.tenant_id,candidate.user_id,candidate.device_id,candidate.version,candidate.digest_version,
 candidate.factor_id,candidate.enrollment_version,candidate.factor_authority_version,
 candidate.issuing_command_id,candidate.issuing_purpose,candidate.issued_at,candidate.expires_at
 FROM lookup k
 CROSS JOIN LATERAL (
  SELECT d.tenant_id,d.user_id,d.device_id,d.version,d.digest_version,d.factor_id,d.enrollment_version,
  d.factor_authority_version,d.issuing_command_id,d.issuing_purpose,d.issued_at,d.expires_at,d.state
  FROM identity_mfa.trusted_devices d
  WHERE d.deployment=$1 AND d.tenant_id=$2 AND d.user_id=$3 AND d.session_schema=$4
  AND d.digest_version=k.digest_version AND d.digest=k.digest
  OFFSET 0
 ) candidate
 WHERE candidate.state='active' AND candidate.expires_at>clock_timestamp()
)
SELECT d.device_id,d.version::text,d.digest_version,d.factor_id,d.enrollment_version::text,d.factor_authority_version::text,d.issuing_command_id,d.issued_at,d.expires_at,clock_timestamp()
FROM candidates d
JOIN identity.users u ON u.tenant_id=d.tenant_id AND u.user_id=d.user_id
JOIN identity_mfa.factor_authorities f ON f.tenant_id=d.tenant_id AND f.user_id=d.user_id
CROSS JOIN LATERAL (
 SELECT true FROM identity_mfa.totp_factors factor
 WHERE factor.tenant_id=d.tenant_id AND factor.factor_id=d.factor_id AND factor.user_id=d.user_id
 AND factor.state=2 AND factor.confirmed_at IS NOT NULL AND factor.enrollment_version=d.enrollment_version
 OFFSET 0
) confirmed_factor
CROSS JOIN LATERAL (
 SELECT true FROM identity.commands origin
 WHERE origin.tenant_id=d.tenant_id AND origin.command_id=d.issuing_command_id AND origin.purpose=d.issuing_purpose AND origin.state='committed'
 OFFSET 0
) committed_origin
WHERE u.status='active' AND f.version=d.factor_authority_version AND f.active_factors BETWEEN 1 AND 64
LIMIT 2`

// Format and encoders prevent implicit export of correlated lookup metadata.
func (TrustedDeviceCompletionMetadata) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceCompletionMetadata(redacted)"))
}
func (TrustedDeviceCompletionMetadata) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }
func (TrustedDeviceCompletionMetadata) MarshalText() ([]byte, error) { return nil, invalidAuthority() }
