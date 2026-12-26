//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// A username/password session of a consenting account records the "username"
// last-login method.
func TestReferenceUsernameLastLoginHTTPS(t *testing.T) {
	fixture := &referenceIdentifierLastLoginFixture{method: reference.UsernameLoginMethod}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, identifierLastLogin: fixture})
	if !fixture.proven {
		t.Fatal("username last-login journey was not reached")
	}
}

// A verified-phone/password session of a consenting account records the
// "phone-password" last-login method.
func TestReferencePhonePasswordLastLoginHTTPS(t *testing.T) {
	fixture := &referenceIdentifierLastLoginFixture{method: reference.PhonePasswordLoginMethod}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, identifierLastLogin: fixture}, true)
	if !fixture.proven {
		t.Fatal("phone last-login journey was not reached")
	}
}

// A verified-phone/password TOTP completion of a consenting account records
// "totp", as the email/password TOTP completion does.
func TestReferencePostgresPhonePasswordTOTPLastLoginHTTPS(t *testing.T) {
	fixture := &referenceIdentifierLastLoginFixture{method: reference.PhonePasswordLoginMethod, totp: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true, phoneTOTPHTTP: true, mfaEnrollment: true, identifierLastLogin: fixture}, true)
	if !fixture.proven {
		t.Fatal("phone TOTP last-login journey was not reached")
	}
}

// A username/password TOTP completion of a consenting account records
// "totp".
func TestReferencePostgresUsernameTOTPLastLoginHTTPS(t *testing.T) {
	fixture := &referenceIdentifierLastLoginFixture{method: reference.UsernameLoginMethod, totp: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, identifierLastLogin: fixture})
	if !fixture.proven {
		t.Fatal("username TOTP last-login journey was not reached")
	}
}

// With email sign-in single-factor, the username TOTP completion alone
// records "totp" and selects the password/TOTP preference owner.
func TestReferencePostgresUsernameTOTPOnlyLastLoginHTTPS(t *testing.T) {
	fixture := &referenceIdentifierLastLoginFixture{method: reference.UsernameLoginMethod, totp: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, usernameTOTPOnly: true, identifierLastLogin: fixture})
	if !fixture.proven {
		t.Fatal("username TOTP-only last-login journey was not reached")
	}
}

// An account with no enrolled factor signs in directly through the selected
// username or phone TOTP owner, and the session records the primary's method.
func TestReferencePostgresIdentifierTOTPKnownEmptyLastLoginHTTPS(t *testing.T) {
	t.Run("username", func(t *testing.T) {
		fixture := &referenceIdentifierLastLoginFixture{method: reference.UsernameLoginMethod, totp: true, fallback: true}
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, identifierLastLogin: fixture})
		if !fixture.proven {
			t.Fatal("username known-empty journey was not reached")
		}
	})
	t.Run("phone", func(t *testing.T) {
		fixture := &referenceIdentifierLastLoginFixture{method: reference.PhonePasswordLoginMethod, totp: true, fallback: true}
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true, phoneTOTPHTTP: true, mfaEnrollment: true, identifierLastLogin: fixture}, true)
		if !fixture.proven {
			t.Fatal("phone known-empty journey was not reached")
		}
	})
}

// A CAPTCHA-verified username/password session of a consenting account
// records "username".
func TestReferencePostgresUsernameSigninCaptchaLastLoginHTTPS(t *testing.T) {
	fixture := &referenceIdentifierLastLoginFixture{method: reference.UsernameLoginMethod}
	journey := &referenceUsernameSigninCaptchaJourney{provider: "hcaptcha", lastLogin: fixture}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameSigninCaptcha: journey, identifierLastLogin: fixture})
	if !journey.proved.Load() || !fixture.proven {
		t.Fatal("username CAPTCHA last-login journey was not reached")
	}
}

// A CAPTCHA-verified verified-phone/password session of a consenting account
// records "phone-password".
func TestReferencePostgresPhonePasswordSigninCaptchaLastLoginHTTPS(t *testing.T) {
	fixture := &referenceIdentifierLastLoginFixture{method: reference.PhonePasswordLoginMethod}
	journey := &referencePhoneSigninCaptchaJourney{lastLogin: fixture}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneSigninCaptcha: journey, identifierLastLogin: fixture}, true)
	if !journey.proved.Load() || !fixture.proven {
		t.Fatal("phone CAPTCHA last-login journey was not reached")
	}
}

// referenceIdentifierLastLoginFixture selects durable last-login history for
// the username and phone password methods; totp also records the TOTP
// completion.
type referenceIdentifierLastLoginFixture struct {
	method       session.LoginMethodID
	totp, proven bool
	// fallback signs in an account with no enrolled factor through the
	// selected TOTP owner, which must issue the session directly.
	fallback bool
	// hint is the selected browser hint codec, which direct username and
	// phone sign-in must issue for their own method.
	hint *session.LastLoginMethodCookieCodec
}

func (p *referenceIdentifierLastLoginFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	methods := []session.LoginMethodID{"password", p.method}
	if p.totp {
		methods = append(methods, "totp")
	}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: referenceEmailOTPLastLoginNamespace, NoticeVersion: "login-method.explicit.1", Methods: methods, Retention: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.LastLoginMethodHistory = true
	c.Session.LastLoginMethod = &policy
	if p.totp || p.fallback || c.HTTPSession == nil {
		return
	}
	key, err := session.NewLastLoginMethodKey(1, []byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_last_method", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	p.hint, err = session.NewLastLoginMethodCookieCodec(session.LastLoginMethodCookieConfig{
		Namespace: "reference.last-method.test", NoticeVersion: "login-hint.en.1",
		Keys: []session.LastLoginMethodKey{key}, ActiveVersion: 1,
		Methods: []session.LoginMethodID{"password", p.method}, Cookie: cookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTPSession.LastLoginMethod = p.hint
}

// assertHint proves a direct sign-in response delivered the host-only hint
// cookie naming the primary's own method.
func (p *referenceIdentifierLastLoginFixture) assertHint(t *testing.T, ctx context.Context, response *http.Response, origin string) {
	t.Helper()
	if p.hint == nil {
		t.Fatal("identifier last-login journey has no hint codec")
	}
	var hints []*http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == "__Host-identity_last_method" {
			hints = append(hints, cookie)
		}
	}
	if len(hints) != 1 {
		t.Fatal("identifier sign-in did not deliver exactly one last-login hint", len(hints))
	}
	cookie := hints[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge <= 0 {
		t.Fatal("identifier sign-in hint is not host-only, secure and bounded")
	}
	method, err := p.hint.Read(ctx, time.Now(), otpTenant, origin, cookie.Value)
	if err != nil || method != p.method {
		t.Fatal("identifier sign-in hint names another method", method, err)
	}
}

// consent seeds the account's explicit consent, the precondition the durable
// last-login tests prove separately.
func (p *referenceIdentifierLastLoginFixture) consent(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at) VALUES($1,$2,$3,'login-method.explicit.1',$4)
 ON CONFLICT(tenant_id,user_id,namespace) DO UPDATE SET consented_at=EXCLUDED.consented_at`,
		otpTenant, string(user), referenceEmailOTPLastLoginNamespace, time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z")); err != nil {
		t.Fatal("last-login consent precondition", err)
	}
}

func (p *referenceIdentifierLastLoginFixture) recorded(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) string {
	t.Helper()
	var method string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,'') FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, otpTenant, string(user), referenceEmailOTPLastLoginNamespace).Scan(&method); err != nil {
		t.Fatal(err)
	}
	return method
}

// proveUsername registers a username account through the real workflows and
// proves its username sign-in records the "username" method.
func (p *referenceIdentifierLastLoginFixture) proveUsername(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin, callback string) {
	t.Helper()
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	issue := func(method string) (string, []*http.Cookie) {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": method}, "", "", nil)
		var out struct {
			FlowID string `json:"flowID"`
		}
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &out) != nil || out.FlowID == "" {
			t.Fatal("username flow unavailable", method, response.StatusCode)
		}
		return out.FlowID, response.Cookies()
	}
	flow, cookies := issue("username-signup")
	response, wire := invoke(http.MethodPost, "/v1/username/signup", map[string]any{"flowID": flow, "email": "last-login-username@example.invalid", "username": "lastlogin", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, "username-last-login-registration", "", cookies)
	if response.StatusCode != http.StatusOK {
		t.Fatal("username signup", response.StatusCode, string(wire))
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("username signup delivery", err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("username signup delivery absent")
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Query().Get("token") == "" {
		t.Fatal("username signup proof absent")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if response, _ := invoke(http.MethodPost, "/v1/email/verification-confirm", map[string]string{"commandID": string(command), "token": parsed.Query().Get("token"), "callback": origin + "/confirm"}, "", "", nil); response.StatusCode != http.StatusOK {
		t.Fatal("username signup confirmation", response.StatusCode)
	}
	var user identity.UserID
	if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.identifiers WHERE tenant_id=$1 AND kind='username'`, otpTenant).Scan(&user); err != nil {
		t.Fatal(err)
	}
	p.consent(t, ctx, f, user)
	flow, cookies = issue("username")
	response, wire = invoke(http.MethodPost, "/v1/username/signin", map[string]any{"flowID": flow, "username": "lastlogin", "password": "synthetic-registration-password", "callbackURL": callback}, "", "", cookies)
	if response.StatusCode != http.StatusOK {
		t.Fatal("username sign-in", response.StatusCode, string(wire))
	}
	if !p.fallback {
		p.assertHint(t, ctx, response, origin)
	}
	if method := p.recorded(t, ctx, f, user); method != string(reference.UsernameLoginMethod) {
		t.Fatal("the username session did not record its last-login method", method)
	}
	p.proven = true
}

// provePhone proves a verified-phone sign-in records "phone-password".
func (p *referenceIdentifierLastLoginFixture) provePhone(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin, callback string, user identity.UserID) {
	t.Helper()
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	p.consent(t, ctx, f, user)
	response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-password", "identifier": "+12025550123", "remember": false}, "", "", nil)
	var flow struct {
		FlowID string `json:"flowID"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || flow.FlowID == "" {
		t.Fatal("phone flow unavailable", response.StatusCode)
	}
	response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", map[string]any{"flowID": flow.FlowID, "phoneNumber": "+12025550123", "password": "synthetic-registration-password", "callbackURL": callback, "remember": false}, "", "", response.Cookies())
	if response.StatusCode != http.StatusOK {
		t.Fatal("phone sign-in", response.StatusCode, string(wire))
	}
	if !p.fallback {
		p.assertHint(t, ctx, response, origin)
	}
	if method := p.recorded(t, ctx, f, user); method != string(reference.PhonePasswordLoginMethod) {
		t.Fatal("the phone session did not record its last-login method", method)
	}
	p.proven = true
}
