package passwordhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
)

// expiredIdle leaves the fixture session 5s before its 30-minute idle limit,
// inside the 20s read window, so a 6s step is a true lifetime expiry.
const expiredIdle = 30*time.Minute - 5*time.Second

func serveExpiredSession(t *testing.T, h http.Handler, r *http.Request) int {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// Each password handler reports a session past its lifetime as 401, both
// when it finds the expiry itself and when the owner's uncommitted denial
// follows that expiry.
func TestVerificationLifetimeExpiryIsUnauthenticated(t *testing.T) {
	t.Run("authenticate", func(t *testing.T) {
		f, c, w := newVerificationActive(t, expiredIdle)
		c.Now = func() time.Time { return f.clock.now.Add(6 * time.Second) }
		h, err := passwordhttp.NewBearerVerificationHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		if code := serveExpiredSession(t, h, verificationRequest(f)); code != http.StatusUnauthorized || w.calls != 0 {
			t.Fatal("verification lifetime expiry at Authenticate", code, w.calls)
		}
	})
	t.Run("owner", func(t *testing.T) {
		f, c, w := newVerificationActive(t, expiredIdle)
		w.result, w.err = password.VerificationResult{Outcome: identity.CommitOutcomeInvalid}, identity.ForbiddenError{}
		w.during = func() { f.clock.now = f.clock.now.Add(6 * time.Second) }
		h, err := passwordhttp.NewBearerVerificationHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		if code := serveExpiredSession(t, h, verificationRequest(f)); code != http.StatusUnauthorized || w.calls != 1 {
			t.Fatal("verification owner denial after lifetime expiry", code, w.calls)
		}
	})
}

func TestFirstPasswordLifetimeExpiryIsUnauthenticated(t *testing.T) {
	t.Run("authenticate", func(t *testing.T) {
		f, c, o := newFirstPasswordActive(t, expiredIdle)
		c.Now = func() time.Time { return f.clock.now.Add(6 * time.Second) }
		h, err := passwordhttp.NewFirstPasswordHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		if code := serveExpiredSession(t, h, firstPasswordRequest(f)); code != http.StatusUnauthorized || o.calls != 0 {
			t.Fatal("first password lifetime expiry at Authenticate", code, o.calls)
		}
	})
	t.Run("owner", func(t *testing.T) {
		f, c, o := newFirstPasswordActive(t, expiredIdle)
		o.result, o.err = password.KeyedFirstPasswordResult{Outcome: identity.CommitOutcomeInvalid}, identity.ProofDeniedError{}
		o.during = func() { f.clock.now = f.clock.now.Add(6 * time.Second) }
		h, err := passwordhttp.NewFirstPasswordHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		if code := serveExpiredSession(t, h, firstPasswordRequest(f)); code != http.StatusUnauthorized || o.calls != 1 {
			t.Fatal("first password owner denial after lifetime expiry", code, o.calls)
		}
	})
}

func TestOAuthFirstPasswordLifetimeExpiryIsUnauthenticated(t *testing.T) {
	t.Run("authenticate", func(t *testing.T) {
		f, c, o := newOAuthFirstPasswordActive(t, expiredIdle)
		c.Now = func() time.Time { return f.clock.now.Add(6 * time.Second) }
		h, err := passwordhttp.NewOAuthFirstPasswordHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		if code := serveExpiredSession(t, h, oauthFirstPasswordRequest(f)); code != http.StatusUnauthorized || o.calls != 0 {
			t.Fatal("OAuth first password lifetime expiry at Authenticate", code, o.calls)
		}
	})
	t.Run("owner", func(t *testing.T) {
		f, c, o := newOAuthFirstPasswordActive(t, expiredIdle)
		o.result, o.err = password.OAuthFirstPasswordResult{Outcome: identity.CommitOutcomeInvalid}, identity.ProofDeniedError{}
		o.onSet = func() { f.clock.now = f.clock.now.Add(6 * time.Second) }
		h, err := passwordhttp.NewOAuthFirstPasswordHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		if code := serveExpiredSession(t, h, oauthFirstPasswordRequest(f)); code != http.StatusUnauthorized || o.calls != 1 {
			t.Fatal("OAuth first password owner denial after lifetime expiry", code, o.calls)
		}
	})
}
