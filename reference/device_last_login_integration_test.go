//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// A remembered-device email/password sign-in of a consenting account records
// its primary method, "password", never the skipped factor; the device
// session then reads and withdraws its own history. Without consent it
// records nothing.
func TestReferencePasswordTrustedDeviceLastLoginHTTPS(t *testing.T) {
	for _, consented := range []bool{true, false} {
		name := "consented"
		if !consented {
			name = "without-consent"
		}
		t.Run(name, func(t *testing.T) {
			record := &referenceDeviceLastLoginFixture{method: "password", methods: []session.LoginMethodID{"password", "totp"}, noConsent: !consented}
			browser := &referenceTrustedDeviceUseHTTPSFixture{selected: true, lastLogin: record}
			fixture := &referenceTrustedDeviceUseFixture{browser: browser}
			proveReferenceTrustedDeviceUseWithLastLogin(t, fixture, record)
			if !fixture.completed || !browser.completed || !record.proven || consented && !record.issuanceProven {
				t.Fatal("remembered-device last-login journey was not reached")
			}
		})
	}
}

// proveReferenceTrustedDeviceUseWithLastLogin runs fixture's remembered-device
// journey on a graph with durable last-login history selected by record.
func proveReferenceTrustedDeviceUseWithLastLogin(t *testing.T, fixture *referenceTrustedDeviceUseFixture, record *referenceDeviceLastLoginFixture) {
	t.Helper()
	extensions := signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceUse:          fixture,
		deviceLastLogin:           record,
	}
	if fixture.phone {
		extensions.phoneEnrollment, extensions.phonePassword, extensions.phoneTOTP = true, true, true
	}
	proveReferenceSignupGraphExtensions(t, false, extensions, true)
}

// referenceDeviceLastLoginFixture selects durable last-login history with
// methods and proves the remembered-device session recorded method.
type referenceDeviceLastLoginFixture struct {
	method  session.LoginMethodID
	methods []session.LoginMethodID
	user    identity.UserID
	proven  bool
	// noConsent leaves the account without consent: the device sign-in
	// must then record nothing.
	noConsent bool
	// issuanceProven marks the device-issuing TOTP completion recording
	// "totp".
	issuanceProven bool
}

// recordedMethod is the user's recorded method, empty when none.
func (p *referenceDeviceLastLoginFixture) recordedMethod(t *testing.T, ctx context.Context, stores liveStores) string {
	t.Helper()
	var method string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,'') FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, otpTenant, string(p.user), referenceEmailOTPLastLoginNamespace).Scan(&method); err != nil {
		t.Fatal(err)
	}
	return method
}

func (p *referenceDeviceLastLoginFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: referenceEmailOTPLastLoginNamespace, NoticeVersion: "login-method.explicit.1", Methods: p.methods, Retention: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.LastLoginMethodHistory = true
	c.Session.LastLoginMethod = &policy
}

// consent seeds the factor owner's explicit consent and clears any method
// earlier sign-ins recorded, so only the device sign-in can record one.
func (p *referenceDeviceLastLoginFixture) consent(t *testing.T, ctx context.Context, stores liveStores, factor mfa.FactorID) {
	t.Helper()
	var user identity.UserID
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(factor)).Scan(&user); err != nil {
		t.Fatal(err)
	}
	p.consentUser(t, ctx, stores, user)
}

// consentUser seeds user's consent unless noConsent selects the refusal row;
// either way it clears earlier history first.
func (p *referenceDeviceLastLoginFixture) consentUser(t *testing.T, ctx context.Context, stores liveStores, user identity.UserID) {
	t.Helper()
	p.user = user
	if _, err := stores.pool.Raw().Exec(ctx, `DELETE FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(p.user)); err != nil {
		t.Fatal(err)
	}
	if p.noConsent {
		return
	}
	if _, err := stores.pool.Raw().Exec(ctx, `INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at) VALUES($1,$2,$3,'login-method.explicit.1',$4)`,
		otpTenant, string(p.user), referenceEmailOTPLastLoginNamespace, time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z")); err != nil {
		t.Fatal("last-login consent precondition", err)
	}
}

func (p *referenceDeviceLastLoginFixture) check(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, response *http.Response) {
	t.Helper()
	var rows int
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(p.user)).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if p.noConsent {
		if rows != 0 {
			t.Fatal("a remembered-device sign-in without consent recorded last-login history")
		}
		p.proven = true
		return
	}
	var method string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,'') FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, otpTenant, string(p.user), referenceEmailOTPLastLoginNamespace).Scan(&method); err != nil {
		t.Fatal(err)
	}
	if method != string(p.method) {
		t.Fatal("the remembered-device session did not record its primary method", method)
	}
	// The remembered-device session itself reads and withdraws its history.
	service, err := features.SessionLastLoginMethods()
	if err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	for _, candidate := range response.Cookies() {
		if candidate.Name != "__Host-identity_trusted_device" {
			cookie = candidate
		}
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := service.Read(ctx, session.LastLoginMethodReadRequest{TenantID: otpTenant, Credential: credential, CorrelationID: "device-last-login"})
	if err != nil || !read.Consented || !read.Resolution.Matches(p.method) {
		t.Fatal("the remembered-device session could not read its last-login method", err)
	}
	csrf, err := session.ParseCSRFToken(response.Header.Get("X-CSRF-Token"))
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	if out, err := service.Change(ctx, reference.SessionLastLoginMethodPreferenceRequest{Source: session.GetRequest{TenantID: otpTenant, Credential: credential}, Proof: csrf,
		Kind: session.LastLoginMethodWithdraw, CommandID: command, CorrelationID: string(command)}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the remembered-device session could not withdraw its consent", err)
	}
	p.proven = true
}
