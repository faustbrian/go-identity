package otphttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
)

// replaySendOwner is a native Send owner with the committed-replay probe. A
// key in committed probes true; Send records every call.
type replaySendOwner struct {
	*sendOwner
	committed map[[32]byte]bool
	probeErr  error
	probes    int
}

func (o *replaySendOwner) KeyedSendReplay(ctx context.Context, r otp.SendRequest) (bool, error) {
	o.probes++
	if _, ok := ctx.Deadline(); !ok || r.Validate() != nil {
		o.t.Error("invalid or unbounded replay probe")
	}
	if o.probeErr != nil {
		return true, o.probeErr
	}
	digest, err := r.IdempotencyKey.Digest([32]byte{1})
	if err != nil {
		return false, err
	}
	return o.committed[digest], nil
}

var _ otphttp.KeyedSendReplayer = (*replaySendOwner)(nil)

func TestEmailSigninSendCommittedReplaySkipsTheBudget(t *testing.T) {
	c, s, r := sendFixture(t)
	owner := &replaySendOwner{sendOwner: s, committed: map[[32]byte]bool{}}
	c.Service = owner
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`
	send := func(key string) *httptest.ResponseRecorder {
		t.Helper()
		request := r.Clone(t.Context())
		request.Header.Set("Idempotency-Key", key)
		request.Body = io.NopCloser(strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request)
		return w
	}
	// Spend the whole destination budget with five new sends; the IP bucket
	// (ten per hour) now holds five.
	for i := range 5 {
		if w := send("budget-" + string(rune('a'+i))); w.Code != http.StatusAccepted {
			t.Fatal("delivery budget changed", i, w.Code)
		}
	}
	// A genuinely new send probes false, pays the spent destination bucket,
	// and is refused with 429 without reaching Send. IP: four left.
	calls, probes := s.calls, owner.probes
	if w := send("new-after-budget"); w.Code != http.StatusTooManyRequests || s.calls != calls || owner.probes != probes+1 {
		t.Fatal("a new send after the budget was not refused", w.Code)
	}
	// An exact replay of a committed send returns its stored receipt after
	// the destination budget is spent. IP: three left.
	committed, err := identity.NewIdempotencyKey([]byte("budget-a"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := committed.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	owner.committed[digest] = true
	w := send("budget-a")
	var out struct {
		Accepted      bool   `json:"accepted"`
		CommitOutcome string `json:"commitOutcome"`
	}
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Accepted || out.CommitOutcome != "committed" || s.calls != calls+1 {
		t.Fatal("a committed same-key replay was charged or not replayed", w.Code, w.Body.String())
	}
	// A probe error is never a skip: the destination bucket is charged and
	// refuses. IP: two left.
	owner.probeErr = errors.New("probe outage")
	if w := send("budget-a"); w.Code != http.StatusTooManyRequests || s.calls != calls+1 {
		t.Fatal("a probe error skipped the budget", w.Code)
	}
	owner.probeErr = nil
	// Committed replays from one IP still pay the IP bucket: two more pass,
	// then the loop hits 429 at the IP limit.
	for i := range 2 {
		if w := send("budget-a"); w.Code != http.StatusAccepted {
			t.Fatal("a committed replay inside the IP budget was refused", i, w.Code)
		}
	}
	calls, probes = s.calls, owner.probes
	for i := range 3 {
		if w := send("budget-a"); w.Code != http.StatusTooManyRequests {
			t.Fatal("a committed replay loop escaped the IP limit", i, w.Code)
		}
	}
	// A flood over the IP budget never reaches the probe or Send.
	if owner.probes != probes || s.calls != calls {
		t.Fatal("an IP-refused request did probe or send work", owner.probes-probes, s.calls-calls)
	}
}

func TestEmailSigninSendWithoutProbeChargesReplays(t *testing.T) {
	c, s, r := sendFixture(t)
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		request := r.Clone(t.Context())
		request.Body = io.NopCloser(strings.NewReader(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request)
		if i == 5 && (w.Code != http.StatusTooManyRequests || s.calls != 5) {
			t.Fatal("an owner without the probe stopped charging same-key replays", w.Code)
		}
	}
}

// replayPhoneOwner adds the committed-replay probe to the phone signin owner.
type replayPhoneOwner struct {
	*phoneSigninOwner
	committed bool
	probeErr  error
	probes    int
}

func (o *replayPhoneOwner) KeyedSendSigninReplay(ctx context.Context, r phone.SigninSendRequest) (bool, error) {
	o.probes++
	if _, ok := ctx.Deadline(); !ok {
		o.t.Error("unbounded phone replay probe")
	}
	if _, err := r.Bindings(); err != nil {
		return false, err
	}
	if o.probeErr != nil {
		return true, o.probeErr
	}
	return o.committed, nil
}

var _ otphttp.KeyedPhoneSendReplayer = (*replayPhoneOwner)(nil)

func TestPhoneSigninSendCommittedReplaySkipsTheBudget(t *testing.T) {
	base, generic, r := sendFixture(t)
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64, AllowNational: true, DefaultRegion: "US"})
	if err != nil {
		t.Fatal(err)
	}
	owner := &replayPhoneOwner{phoneSigninOwner: &phoneSigninOwner{t: t, send: generic.result}}
	h, err := otphttp.NewPhoneSigninSendHandler(otphttp.PhoneSigninSendConfig{Network: base.Network, Service: owner, Policy: policy, Rate: base.Rate, Origin: base.Origin, FlowCookie: base.FlowCookie, Device: base.Device, ActorID: base.ActorID, PolicyRevision: base.PolicyRevision, Now: base.Now, MaximumDuration: base.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	send := func(key string) int {
		t.Helper()
		request := r.Clone(t.Context())
		body := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"2025550123"}`
		request.Body, request.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		request.URL.Path = "/v1/phone/send-signin"
		request.RequestURI = request.URL.RequestURI()
		request.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request)
		return w.Code
	}
	for i := range 5 {
		if code := send("phone-budget-" + string(rune('a'+i))); code != http.StatusAccepted {
			t.Fatal("phone delivery budget changed", i, code)
		}
	}
	// A false answer pays the spent destination bucket.
	sends, probes := owner.sends, owner.probes
	if code := send("phone-new"); code != http.StatusTooManyRequests || owner.sends != sends || owner.probes != probes+1 {
		t.Fatal("a new phone send after the budget was not refused", code)
	}
	// A probe error is never a skip.
	owner.probeErr = errors.New("probe outage")
	if code := send("phone-budget-a"); code != http.StatusTooManyRequests || owner.sends != sends || owner.probes != probes+2 {
		t.Fatal("a phone probe error skipped the budget", code)
	}
	owner.probeErr = nil
	owner.committed = true
	if code := send("phone-budget-a"); code != http.StatusAccepted || owner.sends != sends+1 {
		t.Fatal("a committed phone replay was charged or not replayed", code)
	}
}

// replayResetOwner adds the committed-replay probe to the native reset owner.
type replayResetOwner struct {
	*resetOwner
	committed map[[32]byte]bool
	probeErr  error
	probes    int
}

func (o *replayResetOwner) KeyedSendReplay(ctx context.Context, r otp.SendRequest) (bool, error) {
	o.probes++
	if _, ok := ctx.Deadline(); !ok || r.Validate() != nil || r.Purpose != otp.PurposePasswordReset {
		o.t.Error("invalid or unbounded reset replay probe")
	}
	if o.probeErr != nil {
		return true, o.probeErr
	}
	digest, err := r.IdempotencyKey.Digest([32]byte{1})
	if err != nil {
		return false, err
	}
	return o.committed[digest], nil
}

func TestPasswordResetSendCommittedReplaySkipsOnlyTheDestinationBudget(t *testing.T) {
	c, s, r := resetFixture(t)
	owner := &replayResetOwner{resetOwner: s, committed: map[[32]byte]bool{}}
	c.Service, c.Source = owner, owner
	h, err := otphttp.NewPasswordResetSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`
	send := func(key string) int {
		t.Helper()
		request := r.Clone(t.Context())
		request.Header.Set("Idempotency-Key", key)
		request.Body = io.NopCloser(strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request)
		return w.Code
	}
	for i := range 5 {
		if code := send("reset-budget-" + string(rune('a'+i))); code != http.StatusAccepted {
			t.Fatal("reset delivery budget changed", i, code)
		}
	}
	// A false answer pays the spent destination bucket. IP: four left.
	calls, probes := s.calls, owner.probes
	if code := send("reset-new"); code != http.StatusTooManyRequests || s.calls != calls || owner.probes != probes+1 {
		t.Fatal("a new reset send after the budget was not refused", code)
	}
	// A probe error is never a skip. IP: three left.
	owner.probeErr = errors.New("probe outage")
	if code := send("reset-budget-a"); code != http.StatusTooManyRequests || s.calls != calls {
		t.Fatal("a reset probe error skipped the budget", code)
	}
	owner.probeErr = nil
	committed, err := identity.NewIdempotencyKey([]byte("reset-budget-a"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := committed.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	owner.committed[digest] = true
	// Committed replays pass after the destination budget is spent, until the
	// IP bucket refuses.
	for i := range 3 {
		if code := send("reset-budget-a"); code != http.StatusAccepted || s.calls != calls+i+1 {
			t.Fatal("a committed reset replay was charged or not replayed", i, code)
		}
	}
	calls, probes = s.calls, owner.probes
	for i := range 2 {
		if code := send("reset-budget-a"); code != http.StatusTooManyRequests {
			t.Fatal("a committed reset replay loop escaped the IP limit", i, code)
		}
	}
	if owner.probes != probes || s.calls != calls {
		t.Fatal("an IP-refused reset request did probe or send work")
	}
}
