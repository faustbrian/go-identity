package otphttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
)

// skewedMFAOwner issues the TOTP continuation on a database clock ahead of the
// handler's clock by ahead (when positive), with the longest lifetime the
// ceiling allows. A negative ahead is applied to the handler's clock instead.
type skewedMFAOwner struct {
	phoneMFAOwner
	ahead time.Duration
}

func (o *skewedMFAOwner) Signin(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
	o.attempts++
	stamp := o.config.Now()
	if o.ahead > 0 {
		stamp = stamp.Add(o.ahead)
	}
	o.result = phoneMFAResultAt(o.t, stamp, 5*time.Minute, issuance(o.t, o.config, r), false, &o.wire)
	return o.result, nil
}

// TestPhoneSigninMFAChallengeCeilingAcrossClocks delivers a challenge whose
// expiry the database stamped at the five-minute maximum: with the database
// ahead of the host within identity.MaximumStampLead it is delivered, and
// beyond the lead it is refused.
func TestPhoneSigninMFAChallengeCeilingAcrossClocks(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ahead     time.Duration
		delivered bool
	}{
		{"database 2s ahead", 2 * time.Second, true},
		{"database 100ms behind", -100 * time.Millisecond, true},
		{"database beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, body := fixture(t)
			owner := &skewedMFAOwner{phoneMFAOwner: phoneMFAOwner{phoneSigninOwner: phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}}, ahead: tc.ahead}
			c.Service, c.Source = owner, owner
			c.MFAContinuation = true
			if tc.ahead < 0 {
				// The database trails: the host reads later than the stamps.
				base := c.Now()
				c.Now = func() time.Time {
					if owner.attempts > 0 {
						return base.Add(-tc.ahead)
					}
					return base
				}
			}
			h, err := otphttp.NewPhoneSigninHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := request(body)
			r.URL.Path = "/v1/phone/signin"
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out otphttp.SigninResponse
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			got := w.Code == http.StatusOK && out.ChallengeRequired && w.Header().Get("X-MFA-Token") == owner.wire
			if got != tc.delivered {
				t.Fatal("challenge delivery across clocks", tc.name, w.Code, out)
			}
			if !tc.delivered && (out.ChallengeRequired || w.Header().Get("X-MFA-Token") != "") {
				t.Fatal("refused challenge leaked proof", w.Code, out)
			}
		})
	}
}
