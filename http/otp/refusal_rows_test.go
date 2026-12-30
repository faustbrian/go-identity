package otphttp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

func TestSendRefusesAFlowCookieThatIsNotASessionToken(t *testing.T) {
	c, owner, r := sendFixture(t)
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != "__Host-identity_flow" {
			r.AddCookie(cookie)
		}
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 22)})
	status, out, _ := serveSend(t, h, r)
	if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.CommandID != "" || out.Accepted || owner.calls != 0 {
		t.Fatal("a flow cookie that is no session token reached the owner", status, out)
	}
}

// actorConstructors builds every OTP route that names the configured actor,
// with that actor replaced.
func actorConstructors(t *testing.T, actor identity.ActorID) map[string]func() (http.Handler, error) {
	send, _, _ := sendFixture(t)
	check, _, _ := checkFixture(t)
	signin, _, _ := fixture(t)
	recovery, _, _, _ := recoveryFixture(t)
	reset, _, _ := resetFixture(t)
	phone, _, _ := phoneSendLocalizationFixture(t)
	send.ActorID, check.ActorID, signin.ActorID, recovery.ActorID, reset.ActorID, phone.ActorID = actor, actor, actor, actor, actor, actor
	return map[string]func() (http.Handler, error){
		"email send":     func() (http.Handler, error) { return otphttp.NewEmailSigninSendHandler(send) },
		"phone send":     func() (http.Handler, error) { return otphttp.NewPhoneSigninSendHandler(phone) },
		"check":          func() (http.Handler, error) { return otphttp.NewCheckHandler(check) },
		"email signin":   func() (http.Handler, error) { return otphttp.NewSigninHandler(signin) },
		"phone signin":   func() (http.Handler, error) { return otphttp.NewPhoneSigninHandler(signin) },
		"recovery":       func() (http.Handler, error) { return otphttp.NewSigninRecoveryHandler(recovery) },
		"reset send":     func() (http.Handler, error) { return otphttp.NewPasswordResetSendHandler(reset) },
		"reset":          func() (http.Handler, error) { return otphttp.NewPasswordResetHandler(reset) },
		"reset recovery": func() (http.Handler, error) { return otphttp.NewPasswordResetRecoveryHandler(reset) },
	}
}

func TestOTPConstructorsRefuseAnActorOutsideTheRequestBound(t *testing.T) {
	for name, actor := range map[string]identity.ActorID{
		"over 128 bytes": identity.ActorID(strings.Repeat("a", 129)),
		"control rune":   "actor\u0085",
		"invalid UTF-8":  "actor\xff",
	} {
		for route, build := range actorConstructors(t, actor) {
			if h, err := build(); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an actor outside the request bound was accepted", name, route, err)
			}
		}
	}
	for route, build := range actorConstructors(t, identity.ActorID(strings.Repeat("a", 128))) {
		if h, err := build(); h == nil || err != nil {
			t.Fatal("a 128-byte actor was refused", route, err)
		}
	}
}

// controlTenant is a tenant ID the network resolver admits, since it refuses
// only C0 controls and DEL, but the OTP request bounds refuse for its C1
// control rune.
const controlTenant = identity.TenantID("tenant-\u0085")

func withControlTenant(n identityhttp.NetworkConfig) identityhttp.NetworkConfig {
	n.TenantHosts = []identityhttp.TenantHost{{Host: "tenant.example", TenantID: controlTenant}}
	return n
}

func TestCheckRefusesATenantOutsideTheRequestBound(t *testing.T) {
	c, owner, build := checkFixture(t)
	c.Network = withControlTenant(c.Network)
	status, out, _ := serveCheck(t, c, build(""))
	if status != http.StatusBadRequest || out.Valid || out.Error != "invalid_request" || out.CommitOutcome != "none" || owner.calls != 0 {
		t.Fatal("a tenant outside the request bound reached the check owner", status, out)
	}
}

func TestSigninRefusesATenantOutsideTheRequestBound(t *testing.T) {
	c, owner, body := fixture(t)
	c.Network = withControlTenant(c.Network)
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	var out otphttp.SigninResponse
	if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.SignedIn || owner.sources != 0 || owner.attempts != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("a tenant outside the request bound reached the signin owner", w.Code, w.Body.String())
	}
}
