package passwordhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// signinCSRFProfile is one non-email password signin route with its
// readable-synchronizer constructor.
type signinCSRFProfile struct {
	name, operation, path, canonical, body string
	feature                                func(passwordhttp.SigninConfig, session.CSRFCookiePolicy) (identityhttp.Feature, error)
}

func signinCSRFProfiles() []signinCSRFProfile {
	return []signinCSRFProfile{
		{
			name: "username", operation: "identity.username.signin", path: "/v1/username/signin", canonical: "strasse",
			body: `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","username":"Straße","password":"synthetic-password","callbackURL":""}`,
			feature: func(c passwordhttp.SigninConfig, policy session.CSRFCookiePolicy) (identityhttp.Feature, error) {
				return passwordhttp.NewUsernameFeatureWithSigninCSRFCookie(passwordhttp.UsernameFeatureConfig{Signin: &c}, policy)
			},
		},
		{
			name: "phone", operation: "identity.phone.password-signin", path: "/v1/phone/password-signin", canonical: "+12025550123",
			body:    `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","phoneNumber":"+12025550123","password":"synthetic-password","callbackURL":""}`,
			feature: passwordhttp.NewPhoneSigninFeatureWithSigninCSRFCookie,
		},
	}
}

// profileSignin rebinds the email signin fixture to profile p.
func profileSignin(t *testing.T, p signinCSRFProfile) (*changeFixture, passwordhttp.SigninConfig, *signinWork, *http.Request) {
	t.Helper()
	f, c, work, device := newSignin(t)
	query, flow, err := work.result.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	query.OperationID = p.operation
	if work.result.Recovery, err = password.NewSigninRecovery(query, flow); err != nil {
		t.Fatal(err)
	}
	work.canonical = p.canonical
	request := signinRequest(f, device)
	request.URL.Path, request.RequestURI = p.path, p.path
	request.Body = httptestBody(p.body)
	request.ContentLength = int64(len(p.body))
	return f, c, work, request
}

func httptestBody(body string) *readCloser { return &readCloser{strings.NewReader(body)} }

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

func profileHandler(t *testing.T, p signinCSRFProfile, c passwordhttp.SigninConfig, policy session.CSRFCookiePolicy) http.Handler {
	t.Helper()
	feature, err := p.feature(c, policy)
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Signin", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

// A fresh committed username or phone password signin delivers the original
// synchronizer in the readable cookie and the X-CSRF-Token header, exactly as
// email signin does; a refused signin delivers nothing.
func TestSigninCSRFCookieCoversUsernameAndPhoneSignin(t *testing.T) {
	for _, p := range signinCSRFProfiles() {
		t.Run(p.name, func(t *testing.T) {
			f, c, work, request := profileSignin(t, p)
			signinIssuance(t, f, c, work)
			proof, err := work.result.CSRFToken.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			if work.result.CSRFToken, err = session.ParseCSRFToken(proof); err != nil {
				t.Fatal(err)
			}
			bearer, err := work.result.Issuance.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			if work.result.Issuance.Token, err = session.ParseToken(bearer); err != nil {
				t.Fatal(err)
			}
			out := httptest.NewRecorder()
			profileHandler(t, p, c, signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode)).ServeHTTP(out, request)
			byName := map[string]*http.Cookie{}
			for _, cookie := range out.Result().Cookies() {
				byName[cookie.Name] = cookie
			}
			csrf, authentication := byName["__Host-identity_csrf"], byName["__Host-identity_session"]
			if out.Code != http.StatusOK || csrf == nil || authentication == nil || csrf.Value != proof || out.Header().Get("X-CSRF-Token") != proof || authentication.Value != bearer || csrf.HttpOnly || !authentication.HttpOnly || csrf.MaxAge != authentication.MaxAge {
				t.Fatalf("%s signin did not deliver the original synchronizer: status=%d", p.name, out.Code)
			}
			if work.calls != 1 || work.last.Password.Len() != 0 {
				t.Fatal("selected synchronizer changed admission or cleanup")
			}
		})
		t.Run(p.name+"-denied", func(t *testing.T) {
			_, c, work, request := profileSignin(t, p)
			out := httptest.NewRecorder()
			profileHandler(t, p, c, signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode)).ServeHTTP(out, request)
			if out.Code != http.StatusForbidden || len(out.Header().Values("Set-Cookie")) != 0 || out.Header().Get("X-CSRF-Token") != "" || work.calls != 1 {
				t.Fatalf("%s refused signin delivered browser custody: status=%d", p.name, out.Code)
			}
		})
	}
}

// The readable synchronizer must not reuse any cookie the signin already
// sets, and an unconfigured policy is refused.
func TestSigninCSRFCookieProfilesRejectCollisions(t *testing.T) {
	for _, p := range signinCSRFProfiles() {
		for _, name := range []string{"unconfigured", "__Host-identity_flow", "__Host-identity_device", "__Host-identity_session", "__Host-identity_last_method"} {
			t.Run(p.name+"/"+name, func(t *testing.T) {
				_, c, _, _ := profileSignin(t, p)
				c.LastLoginMethod = signinLastLoginMethodCodec(t)
				policy := session.CSRFCookiePolicy{}
				if name != "unconfigured" {
					policy = signinCSRFCookiePolicy(t, name, http.SameSiteLaxMode)
				}
				if _, err := p.feature(c, policy); !errors.Is(err, identityhttp.ErrInvalidInput) {
					t.Fatalf("%s accepted an invalid synchronizer cookie: %v", p.name, err)
				}
			})
		}
	}
	if _, err := passwordhttp.NewUsernameFeatureWithSigninCSRFCookie(passwordhttp.UsernameFeatureConfig{}, signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode)); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("username synchronizer selected without signin", err)
	}
}

// Phone is the only new profile that admits a remembered-device sign-in, so
// its readable synchronizer must not reuse the trusted-device cookie.
func TestPhoneSigninCSRFCookieRejectsTrustedDeviceCollision(t *testing.T) {
	p := signinCSRFProfiles()[1]
	_, c, primary, _ := profileSignin(t, p)
	c.MFAContinuation = true
	c.Service = mustSelectTrustedDeviceSignin(t, primary, func(context.Context, passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
		return passwordhttp.TrustedDeviceSigninResult{}, nil
	})
	if _, err := passwordhttp.NewPhoneSigninFeatureWithSigninCSRFCookie(c, signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode)); err != nil {
		t.Fatal("distinct synchronizer refused beside a remembered-device phone sign-in", err)
	}
	if _, err := passwordhttp.NewPhoneSigninFeatureWithSigninCSRFCookie(c, signinCSRFCookiePolicy(t, "__Host-identity_trusted_device", http.SameSiteLaxMode)); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("phone synchronizer could overwrite the trusted-device cookie", err)
	}
}
