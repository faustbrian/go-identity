package otphttp_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
)

// TestSigninDeliversDatabaseStampedSessionAcrossClocks stamps the issued OTP
// session as PostgreSQL ahead of or behind this host's clock would. Within
// identity.MaximumStampLead the session is delivered; a session stamped
// further ahead is withheld.
func TestSigninDeliversDatabaseStampedSessionAcrossClocks(t *testing.T) {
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
			c, s, body := fixture(t)
			database := c
			host := c.Now
			database.Now = func() time.Time { return host().Add(tc.ahead) }
			s.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
				return issuance(t, database, r), nil
			}
			h, err := otphttp.NewSigninHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			if (w.Code == 200) != tc.delivered {
				t.Fatalf("database-stamped session across clocks: ahead=%v status=%d", tc.ahead, w.Code)
			}
		})
	}
}
