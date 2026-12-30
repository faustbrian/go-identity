package otphttp_test

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	otphttp "github.com/faustbrian/go-identity/http/otp"
)

func TestSigninRecoveryRefusesARequestWithoutURL(t *testing.T) {
	c, owner, body, _ := recoveryFixture(t)
	h, err := otphttp.NewSigninRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := recoveryRequest(body)
	r.URL = nil
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out struct {
		SignedIn      bool   `json:"signedIn"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	if w.Code != 400 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.SignedIn || owner.calls != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("a request without a URL was not refused exactly", w.Code, w.Body.String())
	}
}
