package otphttp_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
)

func TestCheckHTTPAcceptsTheDurationBounds(t *testing.T) {
	for _, duration := range []time.Duration{time.Millisecond, 30 * time.Second} {
		c, _, _ := checkFixture(t)
		c.MaximumDuration = duration
		if h, err := otphttp.NewCheckHandler(c); h == nil || err != nil {
			t.Fatal("a check duration at the bound was refused", duration, err)
		}
	}
}

func TestCheckHTTPReportsTheExactRateWait(t *testing.T) {
	c, owner, build := checkFixture(t)
	_, ordinary, _ := fixture(t)
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &limitedCheckRate{&shared{ordinary.backend}}, Namespace: "check-mutation", Key: [32]byte{6}, Now: time.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	c.Rate = rate
	status, out, header := serveCheck(t, c, build(""))
	if status != http.StatusTooManyRequests || out.Error != "rate_limited" || out.CommitOutcome != "none" || header.Get("Retry-After") != "60" || owner.calls != 0 {
		t.Fatal("the check rate wait was not reported exactly", status, out, header.Get("Retry-After"))
	}
}

func TestCheckHTTPRefusalWithoutWaitHasNoRetryAfter(t *testing.T) {
	c, owner, build := checkFixture(t)
	r := build("")
	r.Header.Del(otphttp.CheckCodeHeader)
	status, out, header := serveCheck(t, c, r)
	if status != http.StatusBadRequest || out.Error != "invalid_request" || header.Get("Retry-After") != "" || owner.calls != 0 {
		t.Fatal("a refusal without a wait carried Retry-After", status, out, header.Get("Retry-After"))
	}
}

func TestCheckHTTPReportsAWholeSecondInProgressWaitExactly(t *testing.T) {
	c, owner, build := checkFixture(t)
	command, _ := identity.NewCommandID()
	owner.result = otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeInProgress, RetryAfter: 2 * time.Second}
	status, out, header := serveCheck(t, c, build(""))
	if status != http.StatusConflict || out.Error != "in_progress" || out.CommitOutcome != "in_progress" || header.Get("Retry-After") != "2" || owner.calls != 1 {
		t.Fatal("a whole-second in-progress wait was not reported exactly", status, out, header.Get("Retry-After"))
	}
}

func TestCheckHTTPMisdirectsAPublicHost(t *testing.T) {
	c, owner, build := checkFixture(t)
	c.Network.PublicHosts = []string{"login.example"}
	r := build("")
	r.Host = "login.example"
	status, out, _ := serveCheck(t, c, r)
	if status != http.StatusMisdirectedRequest || out.Error != "misdirected_request" || out.CommitOutcome != "none" || owner.calls != 0 {
		t.Fatal("a public host was not misdirected", status, out)
	}
}

func TestCheckHTTPAdmitsTheLongestCode(t *testing.T) {
	c, owner, build := checkFixture(t)
	r := build("")
	r.Header.Set(otphttp.CheckCodeHeader, strings.Repeat("1", 128))
	status, out, _ := serveCheck(t, c, r)
	if status != http.StatusOK || !out.Valid || out.CommitOutcome != "committed" || owner.calls != 1 {
		t.Fatal("a 128-byte code did not reach the owner", status, out)
	}
}

func TestCheckFeatureSelectsExactlyTheCheckOperation(t *testing.T) {
	c, _, _ := checkFixture(t)
	feature, err := otphttp.NewCheckFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != "identity.otp.check" || ops[0].Handler == nil || ops[0].Wire == nil {
		t.Fatal("the check feature did not select exactly its operation", len(ops))
	}
}
