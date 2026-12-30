package mfapostgres

import "strings"

// NewSecurityKeyListReader adds the account's security keys to an existing
// TOTP inventory: confirmed keys as active and unexpired pending enrollments
// as pending, the states the TOTP list shows, in the same factor-ID order and
// with the same fields. A confirmed key's label is read once the label
// column is installed and is empty before that. Its version is the fenced
// row version advanced by every rename the label version counts, so a
// rename moves the listed version as a TOTP rename does while leaving the
// row version that sessions fence untouched. Both owners must borrow the
// same primary pool; the earlier whole-read budget wins. Install the
// security-key factor history first. This selects no enrollment, mutation or
// route, and never reads a credential ID or public key.
func NewSecurityKeyListReader(factors *TOTPListReader, keys *SecurityKeyEnrollmentService) (*TOTPListReader, error) {
	if factors == nil || factors.shared == nil || keys == nil || keys.state == nil || keys.state.pool == nil || keys.state.pool != factors.shared.pool {
		return nil, invalidAuthority()
	}
	native, err := newTOTPListReader(factors.shared, factors.query)
	if err != nil {
		return nil, err
	}
	native.devices = factors.devices
	if keys.state.config.MaximumDuration < native.shared.config.MaximumDuration {
		shared := *native.shared
		shared.config.MaximumDuration = keys.state.config.MaximumDuration
		native.shared = &shared
	}
	if native.query, err = securityKeyListQuery(native.query); err != nil {
		return nil, err
	}
	return native, nil
}

// securityKeyListQuery extends the existing statement rather than executing
// a second snapshot: the method's own rows join the factor JSON the shared
// checks read. It applies once.
func securityKeyListQuery(query string) (string, error) {
	if strings.Contains(query, "base_factor_json") || strings.Count(query, "), factor_json AS (") != 1 || strings.Count(query, "\nSELECT s.version::text") != 1 {
		return "", invalidAuthority()
	}
	query = strings.Replace(query, "), factor_json AS (", "), base_factor_json AS (", 1)
	return strings.Replace(query, "\nSELECT s.version::text", securityKeyListCTEs+"\nSELECT s.version::text", 1), nil
}

// NewOTPSecurityKeyListReader adds the account's security keys to an
// existing TOTP/OTP inventory, as NewSecurityKeyListReader does.
func NewOTPSecurityKeyListReader(factors *OTPListReader, keys *SecurityKeyEnrollmentService) (*OTPListReader, error) {
	if factors == nil {
		return nil, invalidAuthority()
	}
	native, err := NewSecurityKeyListReader(factors.native, keys)
	if err != nil {
		return nil, err
	}
	return &OTPListReader{native: native}, nil
}

// securityKeyListCTEs reads the confirmed keys with their enrollment's
// creation time and the unexpired unconfirmed enrollments, at scope.observed
// in the same snapshot, and merges them into the factor JSON ordered by
// factor ID. Reading the label and label version through the row's JSON
// keeps one statement valid before and after those columns exist. Lookahead keeps overflow
// a refusal rather than a truncation.
const securityKeyListCTEs = `, security_keys AS (
 SELECT k.factor_id,k.state,k.created_at,k.row_version,k.label FROM (
  SELECT f.factor_id,2::smallint AS state,e.created_at,f.row_version+COALESCE((to_jsonb(f)->>'label_version')::numeric,1)-1 AS row_version,COALESCE(to_jsonb(f)->>'label','') AS label
  FROM identity_mfa.security_key_factors f JOIN scope s USING(tenant_id,user_id)
  JOIN identity_mfa.security_key_enrollments e USING(tenant_id,user_id,factor_id)
  UNION ALL
  SELECT e.factor_id,1::smallint,e.created_at,e.row_version,''
  FROM identity_mfa.security_key_enrollments e JOIN scope s USING(tenant_id,user_id)
  WHERE e.expires_at>s.observed
  AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id)
 ) k ORDER BY k.factor_id LIMIT 101
), factor_json AS (
 SELECT COALESCE(jsonb_agg(m.value ORDER BY (m.value->>'ID') COLLATE "C"),'[]'::jsonb) AS value FROM (
  SELECT x.value FROM base_factor_json b CROSS JOIN LATERAL jsonb_array_elements(b.value) x
  UNION ALL
  SELECT jsonb_build_object('ID',factor_id,'Method','security-key','State',state,
  'CreatedAt',created_at,'Version',row_version,'Label',label) FROM security_keys
 ) m
)`
