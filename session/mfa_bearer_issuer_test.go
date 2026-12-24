package session_test

import (
	"net/http"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/session"
)

func TestMFAPasswordBearerSessionIssuerRefusesCookieAndAuthority(t *testing.T) {
	executor := &issueExecutor{}
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	config := session.IssuerConfig{Clock: clock.System{}, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32}
	if issuer, err := session.NewMFAPasswordBearerSessionIssuer(executor, config); err != nil || issuer == nil {
		t.Fatal("bearer password/MFA issuer without cookie state denied", err)
	}
	if _, err := session.NewMFAPasswordSessionIssuer(executor, config); err == nil {
		t.Fatal("cookie password/MFA issuer accepted no cookie policy")
	}
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	withCookie := config
	withCookie.Cookie = cookie
	if _, err := session.NewMFAPasswordBearerSessionIssuer(executor, withCookie); err == nil {
		t.Fatal("bearer password/MFA issuer accepted a cookie policy")
	}
	withAuthority := config
	withAuthority.Authority = &authentication.AuthorityAuthenticator{}
	if _, err := session.NewMFAPasswordBearerSessionIssuer(executor, withAuthority); err == nil {
		t.Fatal("bearer password/MFA issuer accepted an authority authenticator")
	}
}
