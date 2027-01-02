package otphttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

func TestPasswordResetAcceptsTheDurationBounds(t *testing.T) {
	for _, duration := range []time.Duration{time.Millisecond, 30 * time.Second} {
		for _, factory := range []func(otphttp.PasswordResetConfig) (http.Handler, error){otphttp.NewPasswordResetHandler, otphttp.NewPasswordResetRecoveryHandler} {
			c, _, _ := resetFixture(t)
			c.MaximumDuration = duration
			if h, err := factory(c); h == nil || err != nil {
				t.Fatal("a reset duration at the bound was refused", duration, err)
			}
		}
	}
}

func TestPasswordResetReportsTheExactRateWait(t *testing.T) {
	c, s, base := resetFixture(t)
	_, ordinary, _ := fixture(t)
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &limitedCheckRate{&shared{ordinary.backend}}, Namespace: "reset-mutation", Key: [32]byte{7}, Now: c.Now, MaximumDuration: c.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	c.CompletionRate = rate
	status, out, header := serveReset(t, resetHandler(t, c, false), resetRequest(c, s, base, false))
	if status != http.StatusTooManyRequests || out.Error != "rate_limited" || out.CommitOutcome != "none" || header.Get("Retry-After") != "60" || s.completed != 0 {
		t.Fatal("the reset rate wait was not reported exactly", status, out, header.Get("Retry-After"))
	}
}

func TestPasswordResetRefusesEachRequestEnvelopeAlone(t *testing.T) {
	rows := []struct {
		name string
		edit func(*http.Request)
	}{
		// The request URI is kept consistent, as a server sets it, so only
		// the route's own envelope check can refuse these.
		{"query", func(r *http.Request) { r.URL.RawQuery = "a=b"; r.RequestURI = r.URL.RequestURI() }},
		{"empty forced query", func(r *http.Request) { r.URL.ForceQuery = true; r.RequestURI = r.URL.RequestURI() }},
		{"trailer", func(r *http.Request) { r.Trailer = http.Header{"X-Trailer": {"v"}} }},
	}
	for _, row := range rows {
		for _, recover := range []bool{false, true} {
			c, s, base := resetFixture(t)
			r := resetRequest(c, s, base, recover)
			row.edit(r)
			status, out, _ := serveReset(t, resetHandler(t, c, recover), r)
			if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || s.sources != 0 || s.completed != 0 || s.recovered != 0 {
				t.Fatal("a reset request envelope was not refused alone", row.name, recover, status, out)
			}
		}
	}
}

func TestPasswordResetMisdirectsAPublicHost(t *testing.T) {
	for _, recover := range []bool{false, true} {
		c, s, base := resetFixture(t)
		c.Network.PublicHosts = []string{"login.example"}
		r := resetRequest(c, s, base, recover)
		r.Host = "login.example"
		status, out, _ := serveReset(t, resetHandler(t, c, recover), r)
		if status != http.StatusMisdirectedRequest || out.Error != "misdirected_request" || out.CommitOutcome != "none" || s.sources != 0 || s.completed != 0 || s.recovered != 0 {
			t.Fatal("a public host was not misdirected", recover, status, out)
		}
	}
}

func TestPasswordResetRefusesAnExtraFieldBesideValidOnes(t *testing.T) {
	c, s, base := resetFixture(t)
	r := resetRequest(c, s, base, false)
	setBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"`+string(s.sendOwner.result.CommandID)+`","code":"123456","newPassword":" synthetic replacement ","extra":"x"}`)
	status, out, _ := serveReset(t, resetHandler(t, c, false), r)
	if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || s.sources != 0 || s.completed != 0 {
		t.Fatal("a reset body with an extra field was admitted", status, out)
	}
}

func TestPasswordResetAdmitsTheLifetimeBounds(t *testing.T) {
	for _, lifetime := range []time.Duration{time.Second, 10 * time.Minute} {
		c, s, base := resetFixture(t)
		c.Source = &resetSourceOverride{resetOwner: s, user: "original-user", challenge: string(s.sendOwner.result.CommandID), lifetime: lifetime}
		status, out, _ := serveReset(t, resetHandler(t, c, false), resetRequest(c, s, base, false))
		if status != http.StatusOK || !out.Completed || out.CommitOutcome != "committed" || s.completed != 1 {
			t.Fatal("a challenge lifetime at the bound was refused", lifetime, status, out)
		}
	}
}
