package anonymoushttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
)

func TestUpgradeHandleWithoutCustodyIsUnavailable(t *testing.T) {
	c, owner, _, request := upgradeFixture(t)
	anonymoushttp.OverrideUpgradeHandleWithoutCustody(t)
	got := serveUpgrade(t, c, request())
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "none" || got.out.Upgraded || owner.calls != 0 {
		t.Fatal("upgrade Handle without custody was not unavailable before the owner", got.status, got.out)
	}
}

func TestSigninNeverSetsAMalformedRevealedWire(t *testing.T) {
	c, owner, request := signinFixture(t)
	result := freshGuestResult(t, c)
	owner.result = &result
	anonymoushttp.OverrideRevealedWire(t, "not a session token")
	h, err := anonymoushttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request())
	var out anonymoushttp.SigninResponse
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "unavailable" || out.SignedIn || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("a malformed revealed wire was delivered", w.Code, w.Body.String())
	}
}
