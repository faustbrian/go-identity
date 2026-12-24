package anonymoushttp_test

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
)

// The guest session is stamped on database time, which may lead or trail the
// handler's application clock. Delivery admits a stamp within
// identity.MaximumStampLead and refuses one further ahead.
func TestSigninDeliversGuestSessionsStampedOnTheDatabaseClock(t *testing.T) {
	for _, tc := range []struct {
		name      string
		dbAhead   time.Duration
		delivered bool
	}{
		{"database leads by 2s", 2 * time.Second, true},
		{"database trails by 100ms", -100 * time.Millisecond, true},
		{"database leads beyond the maximum lead", identity.MaximumStampLead + time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, request := signinFixture(t)
			result := guestResultStampedAt(t, c, c.Now().Add(tc.dbAhead))
			owner.result = &result
			h, err := anonymoushttp.NewSigninHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request())
			var out anonymoushttp.SigninResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatal("undecodable response")
			}
			if got := w.Code == 200 && out.SignedIn && len(w.Result().Cookies()) == 1; got != tc.delivered {
				t.Fatalf("delivered=%v, want %v: status=%d", got, tc.delivered, w.Code)
			}
		})
	}
}
