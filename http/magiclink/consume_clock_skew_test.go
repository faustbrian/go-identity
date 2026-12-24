package magiclinkhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

// The database stamps the session; the handler reads the host clock. A
// database clock within identity.MaximumStampLead ahead of the host must
// still deliver the fresh session, and a grossly leading stamp fails closed.
func TestConsumeJudgesDatabaseStampedSessionAcrossClocks(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lead      time.Duration
		delivered bool
	}{
		{"database-behind", -2 * time.Second, true},
		{"database-ahead-within-bound", 2 * time.Second, true},
		{"database-ahead-at-bound", identity.MaximumStampLead, true},
		{"database-ahead-beyond-bound", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, w, body := consumeFixture(t)
			database := c
			host := c.Now()
			database.Now = func() time.Time { return host.Add(tc.lead) }
			w.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
				return consumingIssuance(t, database, r), nil
			}
			h, err := magiclinkhttp.NewConsumeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, consumeRequest(body))
			delivered := out.Code == http.StatusOK && len(out.Result().Cookies()) == 1 && out.Header().Get("X-CSRF-Token") != ""
			if delivered != tc.delivered {
				t.Fatal("database-stamped session judged on the wrong clock", tc.lead, out.Code, out.Body.String())
			}
			if !tc.delivered && (out.Code != http.StatusServiceUnavailable || len(out.Result().Cookies()) != 0 || out.Header().Get("X-CSRF-Token") != "") {
				t.Fatal("a grossly leading stamp did not fail closed without credentials", out.Code)
			}
		})
	}
}
