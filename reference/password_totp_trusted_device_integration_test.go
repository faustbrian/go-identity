//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-identity/username"
)

func TestReferencePostgresPasswordTOTPTrustedDeviceHTTPS(t *testing.T) {
	for _, test := range []struct {
		name      string
		requested bool
		ambiguous bool
	}{
		{name: "first-known-commit", requested: true},
		{name: "lost-acknowledgement", requested: true, ambiguous: true},
		{name: "selected-without-trust-request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
				completionCommitFault:     test.ambiguous,
				passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: test.requested},
			}, true)
		})
	}
}

func TestReferencePostgresPasswordTOTPTrustedDeviceSiblingSigninHTTPS(t *testing.T) {
	for _, test := range []struct {
		name     string
		username bool
		phone    bool
	}{
		{name: "username-password-signin", username: true},
		{name: "phone-password-signin", phone: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
				passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{
					trustRequested: true, usernameSignin: test.username, phoneSignin: test.phone,
				},
			}, true)
		})
	}
}

type referencePasswordTOTPTrustedDeviceContextKey struct{}

type referencePasswordTOTPTrustedDeviceFixture struct {
	trustRequested bool
	usernameSignin bool
	phoneSignin    bool
	configuration  reference.PasswordTOTPTrustedDeviceConfiguration
	originalRecord [32]byte
}

func (f *referencePasswordTOTPTrustedDeviceFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := session.NewTrustedDeviceLookupKey(1, bytes.Repeat([]byte{0xd7}, 32))
	if err != nil {
		t.Fatal("trusted-device lookup configuration unavailable")
	}
	f.configuration = reference.PasswordTOTPTrustedDeviceConfiguration{
		Deployment: "reference-password-totp-trusted-device", LookupKey: key,
		Lifetime: 30 * 24 * time.Hour, RotateAfter: 24 * time.Hour,
	}
	c.PasswordSignin.TrustedDevice = &f.configuration
	if f.usernameSignin {
		policy, err := username.NewPolicy(username.ReferencePolicySpec())
		if err != nil {
			t.Fatal("independent username signin policy unavailable")
		}
		c.Username = &reference.UsernameConfiguration{Policy: policy, Signin: true}
		c.HTTPUsername = &reference.HTTPUsernameConfiguration{
			Signin: true, ActorID: c.HTTPPasswordSignin.ActorID, PolicyRevision: c.HTTPPasswordSignin.PolicyRevision,
		}
	}
	if f.phoneSignin {
		policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64})
		if err != nil {
			t.Fatal("independent phone signin policy unavailable")
		}
		c.PhoneSignin = &reference.PhoneSigninConfiguration{Policy: policy}
		c.HTTPPhoneSignin = &reference.HTTPPasswordSigninConfiguration{
			ActorID: c.HTTPPasswordSignin.ActorID, PolicyRevision: c.HTTPPasswordSignin.PolicyRevision,
		}
	}
}

func (f *referencePasswordTOTPTrustedDeviceFixture) requested() bool {
	return f != nil && f.trustRequested
}

func (f *referencePasswordTOTPTrustedDeviceFixture) expectedCookieCount() int {
	if f.requested() {
		return 2
	}
	return 1
}

func (f *referencePasswordTOTPTrustedDeviceFixture) assertCount(t *testing.T, ctx context.Context, stores liveStores, want int) {
	t.Helper()
	if f == nil {
		return
	}
	var count int
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1`, otpTenant).Scan(&count); err != nil || count != want {
		t.Fatal("trusted-device issuance count changed outside its original committed completion")
	}
}

func (f *referencePasswordTOTPTrustedDeviceFixture) assertDelivery(t *testing.T, ctx context.Context, stores liveStores, command identity.CommandID, factor mfa.FactorID, challenge identity.CommandID, sessionID string, response *http.Response, body []byte) []*http.Cookie {
	t.Helper()
	if f == nil {
		return response.Cookies()
	}
	var trusted *http.Cookie
	var ordinary []*http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == "__Host-identity_trusted_device" {
			if trusted != nil {
				t.Fatal("completion delivered duplicate trusted-device cookies")
			}
			trusted = cookie
			continue
		}
		ordinary = append(ordinary, cookie)
	}
	if len(ordinary) != 1 || (trusted != nil) != f.trustRequested {
		t.Fatal("completion did not preserve the ordinary session and requested trusted-device delivery")
	}
	if trusted != nil {
		if !trusted.Secure || !trusted.HttpOnly || trusted.SameSite != http.SameSiteLaxMode || trusted.Path != "/" || trusted.Domain != "" || trusted.MaxAge <= 0 || trusted.MaxAge > int(f.configuration.Lifetime/time.Second) || trusted.Expires.IsZero() {
			t.Fatal("trusted-device cookie lost its fixed browser policy or bounded original expiry")
		}
		if trusted.Value == ordinary[0].Value || bytes.Contains(body, []byte(trusted.Value)) {
			t.Fatal("trusted-device credential reused the session credential or escaped into the response body")
		}
	}
	f.assertIssued(t, ctx, stores, command, factor, challenge, sessionID, trusted)
	return ordinary
}

func (f *referencePasswordTOTPTrustedDeviceFixture) assertIssued(t *testing.T, ctx context.Context, stores liveStores, command identity.CommandID, factor mfa.FactorID, challenge identity.CommandID, sessionID string, cookie *http.Cookie) {
	t.Helper()
	if f == nil {
		return
	}
	if !f.trustRequested {
		f.assertCount(t, ctx, stores, 0)
		return
	}
	f.assertCount(t, ctx, stores, 1)
	commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil {
		t.Fatal("original trusted-device command unavailable")
	}
	var user identity.UserID
	var deployment, storedSession, record string
	var issuedAt, expiresAt time.Time
	var digestVersion uint32
	var digest []byte
	var bound bool
	err = stores.pool.Raw().QueryRow(ctx, `SELECT d.user_id,d.deployment,d.session_id,d.issued_at,d.expires_at,d.digest_version,d.digest,
 d.state='active' AND d.version=1 AND d.factor_id=$3 AND d.continuation_id=$4
 AND d.issuing_purpose='identity.mfa.totp-verify' AND d.session_schema='session_store'
 AND d.user_id=s.user_id AND d.session_version=s.version AND d.family_id=s.family_id
 AND d.family_version=s.family_version AND d.session_digest_version=s.digest_version
 AND d.session_digest=s.digest AND d.session_authority=s.record->'Authority'
 AND d.continuation_scope_digest=c.scope_digest AND d.continuation_version+1=c.version
 AND d.primary_command_id=s.record->'MFA'->>'PrimaryCommandID'
 AND d.continuation_version=(s.record->'MFA'->>'ContinuationVersion')::numeric
 AND d.enrollment_version=p.enrollment_version AND d.factor_authority_version=a.version,
 row_to_json(d)::text
 FROM identity_mfa.trusted_devices d
 JOIN session_store.sessions s ON s.tenant_id=d.tenant_id AND s.session_id=d.session_id
 JOIN identity_mfa.continuations c ON c.tenant_id=d.tenant_id AND c.continuation_id=d.continuation_id
 JOIN identity_mfa.totp_factors p ON p.tenant_id=d.tenant_id AND p.factor_id=d.factor_id
 JOIN identity_mfa.factor_authorities a ON a.tenant_id=d.tenant_id AND a.user_id=d.user_id
 WHERE d.tenant_id=$1 AND d.issuing_command_id=$2`, otpTenant, commandBytes, string(factor), string(challenge)).Scan(&user, &deployment, &storedSession, &issuedAt, &expiresAt, &digestVersion, &digest, &bound, &record)
	if err != nil || !bound || deployment != f.configuration.Deployment || digestVersion != 1 || len(digest) != 32 || sessionID != "" && storedSession != sessionID {
		t.Fatal("trusted-device record lost original account, factor, continuation or committed-session binding")
	}
	if issuedAt.IsZero() || expiresAt.IsZero() || expiresAt.Sub(issuedAt) != f.configuration.Lifetime {
		t.Fatal("trusted-device row did not retain the original issuance and configured expiry")
	}
	fingerprint := sha256.Sum256([]byte(record))
	if f.originalRecord != ([32]byte{}) && f.originalRecord != fingerprint {
		t.Fatal("trusted-device replay or recovery replaced the original issuance record")
	}
	f.originalRecord = fingerprint
	if cookie == nil {
		return
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal("trusted-device cookie was not a canonical credential")
	}
	lookup, err := token.DigestForTrustedDevice(f.configuration.LookupKey, session.TrustedDeviceLookupScope{Deployment: deployment, TenantID: otpTenant, UserID: user})
	if err != nil {
		t.Fatal("trusted-device lookup scope unavailable")
	}
	version, expected := lookup.Bindings()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cookie.Value)
	if err != nil || len(raw) != 32 {
		t.Fatal("trusted-device credential did not contain exactly 32 random bytes")
	}
	defer clear(raw)
	unkeyed := sha256.Sum256(raw)
	cookieExpiryRounding := expiresAt.Sub(cookie.Expires)
	if version != digestVersion || !bytes.Equal(digest, expected[:]) || bytes.Equal(digest, raw) || bytes.Equal(digest, unkeyed[:]) || bytes.Contains([]byte(record), []byte(cookie.Value)) || cookieExpiryRounding < 0 || cookieExpiryRounding >= 2*time.Second {
		t.Fatal("trusted-device storage was not the scoped keyed digest with original cookie expiry")
	}
}
