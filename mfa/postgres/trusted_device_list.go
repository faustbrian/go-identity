package mfapostgres

import "strings"

type trustedDeviceListScope struct{ deployment, sessionSchema string }

// NewTrustedDeviceListReader adds the explicitly selected native device issuer's
// safe inventory to an existing TOTP metadata profile. It copies that reader,
// retaining its selected managed labels and borrowing the same primary pool.
// Install the native issuance history and revocation storage's active-scope
// index first. No additional schema, IO, authority or authentication is created.
// The earlier whole-read budget wins; owners and pool must outlive all reads.
//
// Only committed, unexpired, active devices for this deployment/session schema
// with current confirmed factor authority appear. The native schema records no
// label or last-use timestamp, so those optional projections remain zero. No
// credential, digest, fingerprint or envelope is selected for disclosure.
func NewTrustedDeviceListReader(factors *TOTPListReader, issuer *TrustedDeviceTOTPCompletionIssuer) (*TOTPListReader, error) {
	if factors == nil || factors.devices != nil || factors.query == "" || issuer == nil {
		return nil, invalidAuthority()
	}
	selected, err := NewTrustedDeviceTOTPCompletionIssuer(issuer.config)
	if err != nil {
		return nil, invalidAuthority()
	}
	native, err := newTOTPListReader(factors.shared, factors.query)
	if err != nil {
		return nil, err
	}
	native.devices = &trustedDeviceListScope{deployment: selected.config.Deployment, sessionSchema: selected.config.SessionSchema}
	if selected.config.MaximumDuration < native.shared.config.MaximumDuration {
		shared := *native.shared
		shared.config.MaximumDuration = selected.config.MaximumDuration
		native.shared = &shared
	}
	// Extend the existing statement rather than executing a second snapshot.
	native.query = strings.Replace(native.query, "\nSELECT s.version::text", trustedDeviceListCTEs+"\nSELECT s.version::text", 1)
	native.query = strings.Replace(native.query, "r.remaining,r.sets,r.bad,r.factors\nFROM scope s CROSS JOIN factor_json j CROSS JOIN recovery r", "r.remaining,r.sets,r.bad,r.factors,\n CASE WHEN octet_length(d.value::text)<=65536 THEN d.value::text END\nFROM scope s CROSS JOIN factor_json j CROSS JOIN recovery r CROSS JOIN device_json d", 1)
	return native, nil
}

// The existing active tenant/user/device index supplies stable bounded output.
// Origin/factor checks use their native identities, not display fields as trust.
// All factor, recovery and device metadata shares scope.observed and one MVCC
// snapshot. Lookahead rejects overflow instead of silently truncating the list.
// Native factor_authorities caps active_factors at 64. One lookahead factor
// retains the existing aggregate mismatch denial; materialization prevents a
// tiny-table scan from being repeated for every returned device.
const trustedDeviceListCTEs = `, device_factors AS MATERIALIZED (
 SELECT factor.factor_id,factor.enrollment_version
 FROM identity_mfa.totp_factors factor JOIN scope s USING(tenant_id,user_id)
 WHERE factor.state=2 AND factor.confirmed_at IS NOT NULL
 ORDER BY factor.factor_id LIMIT 65
), devices AS (
 SELECT d.device_id,d.expires_at,d.version
 FROM identity_mfa.trusted_devices d JOIN scope s USING(tenant_id,user_id)
 JOIN device_factors factor ON factor.factor_id=d.factor_id AND factor.enrollment_version=d.enrollment_version
 CROSS JOIN LATERAL (
  SELECT true FROM identity.commands origin
  WHERE origin.tenant_id=d.tenant_id AND origin.command_id=d.issuing_command_id
  AND origin.purpose=d.issuing_purpose AND origin.state='committed'
  OFFSET 0
 ) committed_origin
 WHERE d.state='active' AND d.deployment=$3 AND d.session_schema=$4
 AND d.issued_at<=s.observed AND d.expires_at>s.observed AND d.factor_authority_version=s.version
 ORDER BY d.device_id LIMIT 101
), device_json AS (
 SELECT COALESCE(jsonb_agg(jsonb_build_object('ID',device_id,'ExpiresAt',expires_at,'Version',version)
 ORDER BY device_id),'[]'::jsonb) AS value FROM devices
)`
