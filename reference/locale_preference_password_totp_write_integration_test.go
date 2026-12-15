//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresPasswordTOTPPreferenceWriteHTTPS(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "unselected"
		if selected {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referencePasswordTOTPLocaleWriteFixture{selected: selected}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
				localePreferences: true, localePreferencesHTTP: true, localePasswordTOTPWrite: fixture,
			}, true)
			if !fixture.configured || !fixture.proved || !fixture.checkedAfterLogout || selected && !fixture.passwordDenied {
				t.Fatalf("password/TOTP saved-language journey incomplete: configured=%t ordinaryPasswordDenied=%t completed=%t checkedAfterLogout=%t", fixture.configured, fixture.passwordDenied, fixture.proved, fixture.checkedAfterLogout)
			}
		})
	}
}

// The retained signup, verification, factor-enrollment and password/TOTP signin
// owners issue the actual completed cookie and synchronizer. No authenticating
// identity, factor, session or preference row is seeded by this fixture.
type referencePasswordTOTPLocaleContextKey struct{}

type referencePasswordTOTPLocaleWriteFixture struct {
	configured, passwordDenied, proved, checkedAfterLogout bool
	selected                                               bool
	now                                                    func() time.Time
	origin                                                 string
}

func (j *referencePasswordTOTPLocaleWriteFixture) configure(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if j.configured || c.LocalePreferences == nil || c.LocalePreferenceReadOnly != nil || c.PasswordSignin == nil ||
		c.PasswordSignin.MFA == nil || c.PasswordSignin.TOTP == nil || c.Session == nil {
		t.Fatal("password/TOTP writes require the retained actual password/TOTP graph")
	}
	if j.selected {
		c.LocalePreferences.SessionProfile = reference.LocalePreferenceSessionPasswordTOTP
	}
	c.HTTPLocalePreferences = &reference.HTTPLocalePreferencesConfiguration{
		Get: true, Set: true, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	j.now = c.Session.Native.Execution.Clock.Now
	j.origin = origin
	j.configured = true
}

func (j *referencePasswordTOTPLocaleWriteFixture) provePasswordNotSelected(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, client *http.Client, base string, cookies []*http.Cookie, proof string) {
	t.Helper()
	if !j.configured || j.passwordDenied || len(cookies) != 1 {
		t.Fatal("password/TOTP isolation requires the genuine original password cookie")
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("password signin did not retain its synchronizer", err)
	}
	store, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: csrf})
	if err != nil {
		t.Fatal("bind selected password/TOTP preference owner", err)
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("selected password/TOTP preference reader accepted the password profile", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: id}
	if got, err := store.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("selected password/TOTP preference writer accepted the password profile", err)
	}
	transport := *client
	transport.Jar = nil
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		var body io.Reader
		if method == http.MethodPut {
			body = strings.NewReader(`{"locale":"fi","expectedVersion":"0","noticeVersion":"7"}`)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+"/v1/i18n/preference", body)
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		if method == http.MethodPut {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", j.origin)
			request.Header.Set("X-CSRF-Token", proof)
			request.Header.Set("Idempotency-Key", string(id))
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("password-profile locale HTTPS request", err)
		}
		if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("password/TOTP locale HTTPS selection accepted the password session or issued custody", method, response.StatusCode, err)
		}
	}
	j.passwordDenied = true
}

func (j *referencePasswordTOTPLocaleWriteFixture) prove(t *testing.T, ctx context.Context, live liveStores, features reference.FeatureSet, factor mfa.FactorID, client *http.Client, base, origin string, cookies []*http.Cookie, proof string) func() {
	t.Helper()
	if !j.configured || j.selected && !j.passwordDenied || j.proved || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || !strings.HasPrefix(base, "https://") {
		t.Fatal("password/TOTP locale proof requires the genuine original secure browser cookie")
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("password/TOTP signin did not retain its original synchronizer", err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	read := session.GetRequest{TenantID: otpTenant, Credential: credential}
	original, err := sessions.Get(ctx, read)
	if err != nil || !original.Authenticated {
		t.Fatal("password/TOTP preference witness lacks the original live session", err)
	}
	originalSpec, err := original.Session.Bindings()
	if err != nil || originalSpec.Authentication.Kind != session.AuthenticationVerified || originalSpec.Authentication.Proof.Method != "password" || originalSpec.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose {
		t.Fatal("saved language must consume actual password/TOTP authentication", err)
	}
	originalAuthority, err := originalSpec.Authority.Bindings()
	if err != nil || !originalAuthority.Factor.Present || originalAuthority.Passkey.Present || originalAuthority.Organization.Present {
		t.Fatal("original password/TOTP factor authority absent", err)
	}
	originalCSRF, err := original.Session.CSRFState().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	originalLifetime, err := original.Session.Lifetime(j.now())
	if err != nil {
		t.Fatal(err)
	}
	originalMFA, err := original.Session.MFAAuthentication().Bindings()
	if err != nil || originalMFA.Method != "totp" || originalMFA.FactorID != string(factor) {
		t.Fatal("locale operation did not receive the genuinely completed original TOTP factor", err)
	}
	factorSnapshot := func() [4]string {
		t.Helper()
		var value [4]string
		err := live.pool.Raw().QueryRow(ctx, `SELECT t.enrollment_version::text,a.version::text,t.row_version::text,t.last_step::text
FROM identity_mfa.totp_factors t JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
WHERE t.tenant_id=$1 AND t.user_id=$2 AND t.factor_id=$3 AND t.state=2 AND t.confirmed_at IS NOT NULL AND a.active_factors=1`,
			string(originalSpec.TenantID), string(originalSpec.UserID), string(factor)).Scan(&value[0], &value[1], &value[2], &value[3])
		if err != nil {
			t.Fatal("actual confirmed TOTP enrollment and replay state unavailable", err)
		}
		return value
	}
	factorBefore := factorSnapshot()
	credentials := i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: csrf}
	open := func() *reference.LocalePreferenceService {
		t.Helper()
		store, err := features.LocalePreferences(credentials)
		if err != nil {
			t.Fatal("bind selected password/TOTP preference owner", err)
		}
		return store
	}
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: originalSpec.UserID}
	store := open()
	if !j.selected {
		if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("unselected password/TOTP locale reads fell back to the ordinary password owner", err)
		}
		first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
		if got, err := store.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("unselected password/TOTP locale writes fell back to the ordinary password owner", err)
		}
		transport := *client
		transport.Jar = nil
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			var body io.Reader
			if method == http.MethodPut {
				body = strings.NewReader(`{"locale":"fi","expectedVersion":"0","noticeVersion":"7"}`)
			}
			request, err := http.NewRequestWithContext(ctx, method, base+"/v1/i18n/preference", body)
			if err != nil {
				t.Fatal(err)
			}
			request.AddCookie(cookies[0])
			if method == http.MethodPut {
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", origin)
				request.Header.Set("X-CSRF-Token", proof)
				request.Header.Set("Idempotency-Key", string(first.CommandID))
			}
			response, err := transport.Do(request)
			if err != nil {
				t.Fatal("unselected password/TOTP locale HTTPS request", err)
			}
			if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
				t.Fatal("unselected password/TOTP HTTPS route accepted the completed session or issued custody", method, response.StatusCode, err)
			}
		}
		j.proved = true
		return func() {
			if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) || factorSnapshot() != factorBefore {
				t.Fatal("unselected locale path disclosed revoked authority or consumed MFA", err)
			}
			j.checkedAfterLogout = true
		}
	}
	if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("password/TOTP preference absence became a persisted fallback", err)
	}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
	saved, err := store.SetPreference(ctx, first)
	if err != nil || saved.Locale != "fi" || saved.Version != 1 || saved.ConsentNoticeVersion != localePreferenceNotice {
		t.Fatal("genuine password/TOTP session could not save its native locale", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got != saved {
		t.Fatal("fresh password/TOTP handle did not read the durable saved preference", err)
	}
	cause := localizedGreeting{}
	localized, err := open().Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause})
	if err != nil || localized.Locale != "fi" || localized.Message != "Tervetuloa" || localized.Code != "example.welcome" || !errors.Is(localized, cause) {
		t.Fatal("password/TOTP saved language did not retain localized and machine semantics", err)
	}

	transport := *client
	transport.Jar = nil
	locale := func(method, body, requestOrigin, synchronizer string, id identity.CommandID, status int, wantLocale, wantVersion string) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+"/v1/i18n/preference", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Accept-Language", "en")
		if method != http.MethodGet {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", requestOrigin)
			request.Header.Set("X-CSRF-Token", synchronizer)
			request.Header.Set("Idempotency-Key", string(id))
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("password/TOTP preference HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 4096 || !strings.Contains(response.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("password/TOTP preference response bounds or no-store policy changed", readErr, closeErr)
		}
		if response.StatusCode != status || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("password/TOTP locale status changed or issued new cookie/proof custody", response.StatusCode, status)
		}
		if status != http.StatusOK {
			return
		}
		var value map[string]string
		if err := json.Unmarshal(wire, &value); err != nil || len(value) != 3 || value["locale"] != wantLocale || value["version"] != wantVersion || value["noticeVersion"] != "7" {
			t.Fatal("password/TOTP HTTPS preference differs from its durable original projection", err)
		}
	}
	locale(http.MethodGet, "", "", "", "", http.StatusOK, "fi", "1")
	const english = `{"locale":"en","expectedVersion":"1","noticeVersion":"7"}`
	second := newID()
	locale(http.MethodPut, english, "https://unselected.example", proof, second, http.StatusForbidden, "", "")
	locale(http.MethodPut, english, origin, "", second, http.StatusForbidden, "", "")
	wrongCSRF, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	wrongCredentials := credentials
	wrongCredentials.CSRF = wrongCSRF
	wrong, err := features.LocalePreferences(wrongCredentials)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wrong.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("native locale replay accepted a synchronizer from another session", err)
	}
	wrongWire, err := wrongCSRF.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	locale(http.MethodPut, english, origin, wrongWire, second, http.StatusForbidden, "", "")
	locale(http.MethodPut, english, origin, proof, second, http.StatusOK, "en", "2")
	locale(http.MethodPut, `{"locale":"fi","expectedVersion":"2","noticeVersion":"7"}`, origin, proof, newID(), http.StatusOK, "fi", "3")
	locale(http.MethodPut, english, origin, proof, second, http.StatusOK, "en", "2")
	locale(http.MethodGet, "", "", "", "", http.StatusOK, "fi", "3")
	if got, err := open().SetPreference(ctx, first); err != nil || got != saved {
		t.Fatal("native password/TOTP replay followed a newer HTTPS value", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got.Locale != "fi" || got.Version != 3 {
		t.Fatal("native password/TOTP handle did not observe the HTTPS mutation", err)
	}
	if factorSnapshot() != factorBefore {
		t.Fatal("saved-language operations consumed a factor attempt or changed enrollment/generation")
	}
	current, err := sessions.Get(ctx, read)
	if err != nil || !current.Authenticated {
		t.Fatal("saved-language operations invalidated the original password/TOTP session", err)
	}
	currentSpec, err := current.Session.Bindings()
	if err != nil || !reflect.DeepEqual(currentSpec, originalSpec) {
		t.Fatal("saved-language operations replaced or renewed original session, authentication or factor authority", err)
	}
	currentMFA, err := current.Session.MFAAuthentication().Bindings()
	if err != nil || currentMFA != originalMFA {
		t.Fatal("saved-language operations replaced original MFA completion provenance", err)
	}
	currentCSRF, err := current.Session.CSRFState().Bindings()
	if err != nil || currentCSRF != originalCSRF {
		t.Fatal("saved-language operations changed original synchronizer state", err)
	}
	currentLifetime, err := current.Session.Lifetime(j.now())
	if err != nil || !currentLifetime.AbsoluteExpiresAt.Equal(originalLifetime.AbsoluteExpiresAt) || !currentLifetime.ExpiresAt.Equal(originalLifetime.ExpiresAt) {
		t.Fatal("saved-language operations extended original password/TOTP lifetime", err)
	}
	j.proved = true
	return func() {
		locale(http.MethodGet, "", "", "", "", http.StatusForbidden, "", "")
		locale(http.MethodPut, english, origin, proof, second, http.StatusForbidden, "", "")
		locale(http.MethodPut, `{"locale":"en","expectedVersion":"3","noticeVersion":"7"}`, origin, proof, newID(), http.StatusForbidden, "", "")
		if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("native password/TOTP preference read survived real logout", err)
		}
		if got, err := store.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("native password/TOTP original replay survived real logout", err)
		}
		fresh := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 3, ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
		if got, err := open().SetPreference(ctx, fresh); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("fresh native password/TOTP preference write survived real logout", err)
		}
		if _, err := store.Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause}); !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("revoked password/TOTP authority fell back to an unselected locale source", err)
		}
		j.checkedAfterLogout = true
	}
}
