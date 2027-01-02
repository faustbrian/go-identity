package otphttp_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func TestEmailOTPConstructorsAcceptTheirBounds(t *testing.T) {
	keys := make([]session.CSRFKey, 16)
	for i := range keys {
		key, err := session.NewCSRFKey(uint32(i+1), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	edits := map[string]func(*otphttp.EmailVerificationConfig, *otphttp.EmailChangeConfig){
		"shortest duration": func(v *otphttp.EmailVerificationConfig, c *otphttp.EmailChangeConfig) {
			v.MaximumDuration, c.MaximumDuration = time.Millisecond, time.Millisecond
		},
		"longest duration": func(v *otphttp.EmailVerificationConfig, c *otphttp.EmailChangeConfig) {
			v.MaximumDuration, c.MaximumDuration = 30*time.Second, 30*time.Second
		},
		"sixteen keys": func(v *otphttp.EmailVerificationConfig, c *otphttp.EmailChangeConfig) {
			v.CSRFKeys, c.CSRFKeys = keys, keys
		},
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			for _, change := range []bool{false, true} {
				for mode := range 3 {
					h := newEmailOTPHarness(t)
					edit(&h.verification, &h.change)
					// handler fails the test when construction refuses.
					h.handler(change, mode)
				}
			}
		})
	}
}

func TestEmailOTPCompletionReportsTheExactRateWait(t *testing.T) {
	for _, change := range []bool{false, true} {
		for _, mode := range []int{1, 2} {
			h := newEmailOTPHarness(t)
			_, rateOwner, _ := fixture(t)
			rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &limitedCheckRate{&shared{rateOwner.backend}}, Namespace: "email-otp-mutation", Key: [32]byte{8}, Now: h.verification.Now, MaximumDuration: h.verification.MaximumDuration})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rate.Close() })
			h.verification.VerificationRate, h.change.VerificationRate = rate, rate
			status, out, header := h.serve(change, mode, nil)
			if status != http.StatusTooManyRequests || out.Error != "rate_limited" || out.CommitOutcome != "none" || header.Get("Retry-After") != "60" || h.owner.calls != 0 {
				t.Fatal("the email OTP rate wait was not reported exactly", change, mode, status, out, header.Get("Retry-After"))
			}
		}
	}
}

func TestEmailOTPRoutesRefuseEachEnvelopeAndRealmAlone(t *testing.T) {
	rows := []struct {
		name   string
		edit   func(*emailOTPHarness, *http.Request)
		status int
		code   string
	}{
		// The request URI is kept consistent, as a server sets it, so only
		// the route's own envelope check can refuse these.
		{"query", func(_ *emailOTPHarness, r *http.Request) { r.URL.RawQuery = "a=b"; r.RequestURI = r.URL.RequestURI() }, http.StatusBadRequest, "invalid_request"},
		{"empty forced query", func(_ *emailOTPHarness, r *http.Request) {
			r.URL.ForceQuery = true
			r.RequestURI = r.URL.RequestURI()
		}, http.StatusBadRequest, "invalid_request"},
		{"trailer", func(_ *emailOTPHarness, r *http.Request) { r.Trailer = http.Header{"X-Trailer": {"v"}} }, http.StatusBadRequest, "invalid_request"},
		{"public host", func(_ *emailOTPHarness, r *http.Request) { r.Host = "login.example" }, http.StatusMisdirectedRequest, "misdirected_request"},
	}
	for _, row := range rows {
		for _, change := range []bool{false, true} {
			for mode := range 3 {
				h := newEmailOTPHarness(t)
				h.verification.Network.PublicHosts = []string{"login.example"}
				h.change.Network.PublicHosts = []string{"login.example"}
				status, out, _ := h.serve(change, mode, func(r *http.Request) { row.edit(h, r) })
				if status != row.status || out.Error != row.code || out.CommitOutcome != "none" || h.owner.calls != 0 {
					t.Fatal("an email OTP envelope or realm was not refused alone", row.name, change, mode, status, out)
				}
			}
		}
	}
}

// methodEmailOTPOwner records which consuming or historical owner method a
// route called, so completion and recovery cannot trade owners unseen.
type methodEmailOTPOwner struct {
	*emailOTPOwner
	called []string
}

func (o *methodEmailOTPOwner) EmailVerify(ctx context.Context, r otp.EmailVerifyRequest) (otp.EmailVerifyResult, error) {
	o.called = append(o.called, "verify")
	return o.emailOTPOwner.EmailVerify(ctx, r)
}
func (o *methodEmailOTPOwner) RecoverEmailVerify(ctx context.Context, r otp.EmailVerifyRecoveryRequest) (otp.EmailVerifyResult, error) {
	o.called = append(o.called, "recover-verify")
	return o.emailOTPOwner.RecoverEmailVerify(ctx, r)
}
func (o *methodEmailOTPOwner) EmailChangeConfirm(ctx context.Context, r otp.EmailChangeConfirmRequest) (otp.EmailChangeResult, error) {
	o.called = append(o.called, "confirm")
	return o.emailOTPOwner.EmailChangeConfirm(ctx, r)
}
func (o *methodEmailOTPOwner) RecoverEmailChange(ctx context.Context, r otp.EmailChangeRecoveryRequest) (otp.EmailChangeResult, error) {
	o.called = append(o.called, "recover-change")
	return o.emailOTPOwner.RecoverEmailChange(ctx, r)
}

func TestEmailOTPRoutesCallOnlyTheirOwnOwnerMethod(t *testing.T) {
	want := map[bool][3]string{false: {"", "verify", "recover-verify"}, true: {"", "confirm", "recover-change"}}
	for _, change := range []bool{false, true} {
		for _, mode := range []int{1, 2} {
			h := newEmailOTPHarness(t)
			owner := &methodEmailOTPOwner{emailOTPOwner: h.owner}
			h.verification.Service, h.change.Service = owner, owner
			h.serve(change, mode, nil)
			if len(owner.called) != 1 || owner.called[0] != want[change][mode] {
				t.Fatal("an email OTP route called another owner method", change, mode, owner.called)
			}
		}
	}
}
