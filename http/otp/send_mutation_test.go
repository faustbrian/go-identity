package otphttp_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
)

func TestSendConstructorAdmitsItsExactBounds(t *testing.T) {
	for name, edit := range map[string]func(*otphttp.EmailSigninSendConfig){
		"shortest duration": func(c *otphttp.EmailSigninSendConfig) { c.MaximumDuration = time.Millisecond },
		"longest duration":  func(c *otphttp.EmailSigninSendConfig) { c.MaximumDuration = 30 * time.Second },
		"longest target":    func(c *otphttp.EmailSigninSendConfig) { c.TargetID = strings.Repeat("t", 256) },
	} {
		c, _, _ := sendFixture(t)
		edit(&c)
		if h, err := otphttp.NewEmailSigninSendHandler(c); h == nil || err != nil {
			t.Fatal("a send configuration at its exact bound was refused", name, err)
		}
	}
	c, _, _ := sendFixture(t)
	c.TargetID = strings.Repeat("t", 257)
	if h, err := otphttp.NewEmailSigninSendHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a target past its bound was accepted", err)
	}
}

func TestSendResetSelectionRefusesInconsistentComposition(t *testing.T) {
	for name, row := range map[string]struct {
		target  string
		phone   bool
		captcha bool
	}{
		"foreign target": {target: "identity.otp.signin"},
		"phone profile":  {target: "identity.otp.password-reset", phone: true},
		"captcha":        {target: "identity.otp.password-reset", captcha: true},
	} {
		c, native, _ := sendFixture(t)
		c.TargetID = row.target
		if row.captcha {
			c.Captcha = &captchaSendOwner{sendOwner: native}
		}
		_, reset, _ := resetFixture(t)
		if h, err := otphttp.NewResetSelectionSendHandlerForMutation(c, reset, row.phone); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an inconsistent password reset send was composed", name, err)
		}
	}
	c, _, _ := sendFixture(t)
	c.TargetID = "identity.otp.password-reset"
	_, reset, _ := resetFixture(t)
	if h, err := otphttp.NewResetSelectionSendHandlerForMutation(c, reset, false); h == nil || err != nil {
		t.Fatal("a consistent password reset send was refused", err)
	}
}

func TestSendRefusesEachTransportExtraAlone(t *testing.T) {
	rows := map[string]func(*http.Request){
		"query":       func(r *http.Request) { r.URL.RawQuery = "a=b" },
		"empty query": func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":     func(r *http.Request) { r.Trailer = http.Header{"X-Trailer": {"v"}} },
	}
	for name, edit := range rows {
		c, owner, r := sendFixture(t)
		h, err := otphttp.NewEmailSigninSendHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		edit(r)
		// The envelope refuses a RequestURI that disagrees with the URL, so
		// keep them equal to reach the route's own check.
		r.RequestURI = r.URL.RequestURI()
		status, out, header := serveSend(t, h, r)
		if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || header.Get("Allow") != "" || owner.calls != 0 {
			t.Fatal("a transport extra was admitted", name, status, out)
		}
	}
	c, owner, r := sendFixture(t)
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r.Method = http.MethodPut
	status, out, header := serveSend(t, h, r)
	if status != http.StatusMethodNotAllowed || out.Error != "method_not_allowed" || header.Get("Allow") != http.MethodPost || owner.calls != 0 {
		t.Fatal("a wrong method was not refused exactly", status, out, header.Get("Allow"))
	}
}

func TestSendRefusesAPublicHost(t *testing.T) {
	c, owner, r := sendFixture(t)
	c.Network.PublicHosts = []string{"login.example"}
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "login.example"
	status, out, _ := serveSend(t, h, r)
	if status != http.StatusMisdirectedRequest || out.Error != "misdirected_request" || out.CommitOutcome != "none" || owner.calls != 0 {
		t.Fatal("a public host reached the tenant send", status, out)
	}
}

// cancelledReadBody cancels the request, then fails the read with an error
// that is not itself a context error.
type cancelledReadBody struct{ cancel context.CancelFunc }

func (b cancelledReadBody) Read([]byte) (int, error) {
	b.cancel()
	return 0, io.ErrUnexpectedEOF
}
func (cancelledReadBody) Close() error { return nil }

func TestSendReportsACancelledRequestAsUnavailable(t *testing.T) {
	c, owner, r := sendFixture(t)
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(r.Context())
	t.Cleanup(cancel)
	r = r.WithContext(ctx)
	r.Body = cancelledReadBody{cancel}
	status, out, _ := serveSend(t, h, r)
	if status != http.StatusServiceUnavailable || out.Error != "unavailable" || owner.calls != 0 {
		t.Fatal("a cancelled request read was reported as client input", status, out)
	}
}

func TestSendCaptchaAdmitsItsLongestToken(t *testing.T) {
	for _, size := range []int{8192, 8193} {
		c, native, r := sendFixture(t)
		c.Network.Limits.MaximumBodyBytes, c.Network.Limits.MaximumDecodedBytes = 16384, 16384
		selected := &captchaSendOwner{sendOwner: native}
		c.Captcha = selected
		h, err := otphttp.NewEmailSigninSendHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		token := string(bytes.Repeat([]byte("a"), size))
		status, out, _ := serveSend(t, h, withSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@example.test","captchaToken":"`+token+`"}`))
		if size == 8192 && (status != http.StatusAccepted || !out.Accepted || len(selected.tokens) != 1 || selected.tokens[0] != token) {
			t.Fatal("the longest captcha token was refused", status, out)
		}
		if size == 8193 && (status != http.StatusBadRequest || out.Error != "invalid_request" || len(selected.tokens) != 0 || native.calls != 0) {
			t.Fatal("an overlong captcha token was admitted", status, out)
		}
	}
}

func TestSendLimitedAnswersOnlyItsBoundedWait(t *testing.T) {
	for _, row := range []struct {
		err    otp.SendLimitedError
		status int
		retry  string
	}{
		{otp.NewSendLimitedError(time.Second), http.StatusTooManyRequests, "1"},
		{otp.NewSendLimitedError(time.Hour), http.StatusTooManyRequests, "3600"},
		{otp.SendLimitedError{}, http.StatusServiceUnavailable, ""},
		{otp.SendLimitedError{RetryAfter: time.Hour + time.Second}, http.StatusServiceUnavailable, ""},
	} {
		c, owner, r := sendFixture(t)
		owner.result, owner.err = otp.SendResult{}, row.err
		h, err := otphttp.NewEmailSigninSendHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		status, out, header := serveSend(t, h, r)
		want := map[int]string{http.StatusTooManyRequests: "rate_limited", http.StatusServiceUnavailable: "unavailable"}[row.status]
		outcome := map[int]string{http.StatusTooManyRequests: "not_committed", http.StatusServiceUnavailable: "unknown"}[row.status]
		if status != row.status || out.Error != want || out.CommitOutcome != outcome || header.Get("Retry-After") != row.retry || owner.calls != 1 {
			t.Fatal("a send limit was answered wrongly", row.err.RetryAfter, status, out, header.Get("Retry-After"))
		}
	}
}
