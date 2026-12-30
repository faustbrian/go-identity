package otphttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

// An actor ID the authorization request admits, only its non-emptiness, but
// the OTP request bounds refuse at 128 bytes.
var overlongActor = identity.ActorID(strings.Repeat("a", 129))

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

func TestSendRefusesAnActorOverTheRequestBound(t *testing.T) {
	c, owner, r := sendFixture(t)
	c.ActorID = overlongActor
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	status, out, _ := serveSend(t, h, r)
	if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.CommandID != "" || out.Accepted || owner.calls != 0 {
		t.Fatal("an overlong actor reached the send owner", status, out)
	}
}

func TestCheckRefusesAnActorOverTheRequestBound(t *testing.T) {
	c, owner, build := checkFixture(t)
	c.ActorID = overlongActor
	status, out, _ := serveCheck(t, c, build(""))
	if status != http.StatusBadRequest || out.Valid || out.Error != "invalid_request" || out.CommitOutcome != "none" || owner.calls != 0 {
		t.Fatal("an overlong actor reached the check owner", status, out)
	}
}

func TestSigninRefusesAnActorOverTheRequestBound(t *testing.T) {
	c, owner, body := fixture(t)
	c.ActorID = overlongActor
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	var out otphttp.SigninResponse
	if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.SignedIn || owner.sources != 0 || owner.attempts != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("an overlong actor reached the signin owner", w.Code, w.Body.String())
	}
}
