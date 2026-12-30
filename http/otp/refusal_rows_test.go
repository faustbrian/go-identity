package otphttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

func TestSendRefusesAFlowCookieThatIsNotASessionToken(t *testing.T) {
	c, owner, r := sendFixture(t)
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != "__Host-identity_flow" {
			r.AddCookie(cookie)
		}
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 22)})
	status, out, _ := serveSend(t, h, r)
	if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.CommandID != "" || out.Accepted || owner.calls != 0 {
		t.Fatal("a flow cookie that is no session token reached the owner", status, out)
	}
}

// actorConstructors builds every OTP route that names the configured actor,
// with that actor replaced.
func actorConstructors(t *testing.T, actor identity.ActorID) map[string]func() (http.Handler, error) {
	send, _, _ := sendFixture(t)
	check, _, _ := checkFixture(t)
	signin, _, _ := fixture(t)
	recovery, _, _, _ := recoveryFixture(t)
	reset, _, _ := resetFixture(t)
	phone, _, _ := phoneSendLocalizationFixture(t)
	send.ActorID, check.ActorID, signin.ActorID, recovery.ActorID, reset.ActorID, phone.ActorID = actor, actor, actor, actor, actor, actor
	return map[string]func() (http.Handler, error){
		"email send":     func() (http.Handler, error) { return otphttp.NewEmailSigninSendHandler(send) },
		"phone send":     func() (http.Handler, error) { return otphttp.NewPhoneSigninSendHandler(phone) },
		"check":          func() (http.Handler, error) { return otphttp.NewCheckHandler(check) },
		"email signin":   func() (http.Handler, error) { return otphttp.NewSigninHandler(signin) },
		"phone signin":   func() (http.Handler, error) { return otphttp.NewPhoneSigninHandler(signin) },
		"recovery":       func() (http.Handler, error) { return otphttp.NewSigninRecoveryHandler(recovery) },
		"reset send":     func() (http.Handler, error) { return otphttp.NewPasswordResetSendHandler(reset) },
		"reset":          func() (http.Handler, error) { return otphttp.NewPasswordResetHandler(reset) },
		"reset recovery": func() (http.Handler, error) { return otphttp.NewPasswordResetRecoveryHandler(reset) },
	}
}

func TestOTPConstructorsRefuseAnActorOutsideTheRequestBound(t *testing.T) {
	for name, actor := range map[string]identity.ActorID{
		"over 128 bytes": identity.ActorID(strings.Repeat("a", 129)),
		"control rune":   "actor\u0085",
		"invalid UTF-8":  "actor\xff",
	} {
		for route, build := range actorConstructors(t, actor) {
			if h, err := build(); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an actor outside the request bound was accepted", name, route, err)
			}
		}
	}
	for route, build := range actorConstructors(t, identity.ActorID(strings.Repeat("a", 128))) {
		if h, err := build(); h == nil || err != nil {
			t.Fatal("a 128-byte actor was refused", route, err)
		}
	}
}

// controlTenant is a tenant the network resolver refuses since it holds a C1
// control rune. The routes' own request bound must refuse it too, so these
// rows hand it to the request through OverrideRequestTenant.
const controlTenant = identity.TenantID("tenant-\u0085")

// countingCheckRate admits every budget and counts each charge.
type countingCheckRate struct {
	*shared
	charges int
}

func (r *countingCheckRate) AdmitAtomicStrict(_ context.Context, request ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	r.charges++
	out := ratelimit.AtomicBatchDecision{CommandID: request.CommandID, Allowed: true, Decisions: make([]ratelimit.Decision, len(request.Requests))}
	for n, item := range request.Requests {
		out.Decisions[n] = ratelimit.Decision{Allowed: true, Remaining: item.Policy.Limit() - item.Cost, Limit: item.Policy.Limit(), Reset: item.Now.Add(item.Policy.Period()), Reason: ratelimit.ReasonAllowed}
	}
	return out, nil
}

func TestCheckRequestBoundRefusesAControlTenant(t *testing.T) {
	c, owner, build := checkFixture(t)
	_, ordinary, _ := fixture(t)
	backend := &countingCheckRate{shared: &shared{ordinary.backend}}
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: backend, Namespace: "check-control-tenant", Key: [32]byte{5}, Now: time.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	c.Rate = rate
	otphttp.OverrideRequestTenant(t, controlTenant)
	status, out, _ := serveCheck(t, c, build(""))
	if status != http.StatusBadRequest || out.Valid || out.Error != "invalid_request" || out.CommitOutcome != "none" || owner.calls != 0 || backend.charges != 0 {
		t.Fatal("a control tenant passed the check request bound or was charged", status, out, backend.charges)
	}
}

func TestSigninRequestBoundRefusesAControlTenant(t *testing.T) {
	c, owner, body := fixture(t)
	otphttp.OverrideRequestTenant(t, controlTenant)
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	var out otphttp.SigninResponse
	if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.SignedIn ||
		owner.sources != 0 || owner.attempts != 0 || owner.backend.Len() != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("a control tenant passed the signin request bound or was charged", w.Code, w.Body.String(), owner.backend.Len())
	}
}
