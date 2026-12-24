package magiclinkhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

// replayWork is a native Request owner with the committed-replay probe. A key
// in committed probes true; every Request and probe is counted.
type replayWork struct {
	t         *testing.T
	committed map[[32]byte]bool
	probeErr  error
	probes    int
	calls     int
}

func (w *replayWork) RequestRateSource(context.Context, email.AddressInput) (string, error) {
	return "person@example.test", nil
}

func (w *replayWork) Request(_ context.Context, r magiclink.RequestRequest) (magiclink.RequestResult, error) {
	w.calls++
	return magiclink.RequestResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeCommitted, Accepted: true}, nil
}

func (w *replayWork) KeyedRequestReplay(ctx context.Context, r magiclink.RequestRequest) (bool, error) {
	w.probes++
	if _, ok := ctx.Deadline(); !ok || r.Validate() != nil {
		w.t.Error("invalid or unbounded magic-link replay probe")
	}
	if w.probeErr != nil {
		return true, w.probeErr
	}
	digest, err := r.IdempotencyKey.Digest([32]byte{1})
	if err != nil {
		return false, err
	}
	return w.committed[digest], nil
}

var _ magiclinkhttp.KeyedRequestReplayer = (*replayWork)(nil)

func TestRequestCommittedReplaySkipsOnlyTheDestinationBudget(t *testing.T) {
	c, _ := fixture(t)
	owner := &replayWork{t: t, committed: map[[32]byte]bool{}}
	c.Service = owner
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	send := func(key string) int {
		t.Helper()
		r := request(body)
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// Five new requests spend the destination bucket (five per hour); the IP
	// bucket (ten per hour) now holds five.
	for i := range 5 {
		if code := send("budget-" + string(rune('a'+i))); code != http.StatusOK {
			t.Fatal("delivery budget changed", i, code)
		}
	}
	// A false answer pays the spent destination bucket. IP: four left.
	calls, probes := owner.calls, owner.probes
	if code := send("budget-new"); code != http.StatusTooManyRequests || owner.calls != calls || owner.probes != probes+1 {
		t.Fatal("a new request after the budget was not refused", code)
	}
	// A probe error is never a skip. IP: three left.
	owner.probeErr = errors.New("probe outage")
	if code := send("budget-a"); code != http.StatusTooManyRequests || owner.calls != calls {
		t.Fatal("a probe error skipped the budget", code)
	}
	owner.probeErr = nil
	committed, err := identity.NewIdempotencyKey([]byte("budget-a"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := committed.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	owner.committed[digest] = true
	// Committed same-key replays pass after the destination budget is spent,
	// until the IP bucket refuses.
	for i := range 3 {
		if code := send("budget-a"); code != http.StatusOK || owner.calls != calls+i+1 {
			t.Fatal("a committed replay was charged or not replayed", i, code)
		}
	}
	calls, probes = owner.calls, owner.probes
	for i := range 2 {
		if code := send("budget-a"); code != http.StatusTooManyRequests {
			t.Fatal("a committed replay loop escaped the IP limit", i, code)
		}
	}
	// A flood over the IP budget never reaches the probe or Request.
	if owner.probes != probes || owner.calls != calls {
		t.Fatal("an IP-refused request did probe or request work")
	}
}

func TestRequestWithoutProbeChargesReplays(t *testing.T) {
	c, _ := fixture(t)
	owner := &replayWork{t: t}
	c.Service = struct{ magiclinkhttp.RequestService }{owner}
	h, err := magiclinkhttp.NewRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if i == 5 && (w.Code != http.StatusTooManyRequests || owner.calls != 5 || owner.probes != 0) {
			t.Fatal("an owner without the probe stopped charging same-key replays", w.Code)
		}
	}
}

// captchaReplayWork is a CAPTCHA-selected owner with the committed-replay
// probe; the probe must receive the request's own token.
type captchaReplayWork struct {
	replayWork
	tokens []string
}

func (w *captchaReplayWork) RequestWithCaptcha(ctx context.Context, r magiclink.CaptchaRequest) (magiclink.RequestResult, error) {
	return w.Request(ctx, r.Request)
}

func (*captchaReplayWork) CaptchaRejected(error) bool { return false }

func (w *captchaReplayWork) KeyedCaptchaRequestReplay(ctx context.Context, r magiclink.CaptchaRequest) (bool, error) {
	w.tokens = append(w.tokens, string(r.CaptchaToken))
	return w.KeyedRequestReplay(ctx, r.Request)
}

var (
	_ magiclink.CaptchaRequester                = (*captchaReplayWork)(nil)
	_ magiclinkhttp.KeyedCaptchaRequestReplayer = (*captchaReplayWork)(nil)
	_ magiclinkhttp.RequestCaptchaRejecter      = (*captchaReplayWork)(nil)
)

func TestRequestCaptchaCommittedReplaySkipsOnlyTheDestinationBudget(t *testing.T) {
	c, _ := requestCaptchaFixture(t)
	owner := &captchaReplayWork{replayWork: replayWork{t: t, committed: map[[32]byte]bool{}}}
	c.Service = owner
	h, _ := requestCaptchaDocument(t, c, true)
	send := func(key string) int {
		t.Helper()
		r := request(requestCaptchaBody(`,"captchaToken":"original-token"`))
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := range 5 {
		if code := send("captcha-" + string(rune('a'+i))); code != http.StatusOK {
			t.Fatal("CAPTCHA delivery budget changed", i, code)
		}
	}
	// A false answer pays the spent destination bucket.
	calls, probes := owner.calls, owner.probes
	if code := send("captcha-new"); code != http.StatusTooManyRequests || owner.calls != calls || owner.probes != probes+1 {
		t.Fatal("a new CAPTCHA request after the budget was not refused", code)
	}
	// A probe error is never a skip.
	owner.probeErr = errors.New("probe outage")
	if code := send("captcha-a"); code != http.StatusTooManyRequests || owner.calls != calls || owner.probes != probes+2 {
		t.Fatal("a CAPTCHA probe error skipped the budget", code)
	}
	owner.probeErr = nil
	committed, err := identity.NewIdempotencyKey([]byte("captcha-a"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := committed.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	owner.committed[digest] = true
	if code := send("captcha-a"); code != http.StatusOK || owner.calls != calls+1 {
		t.Fatal("a committed CAPTCHA replay was charged or not replayed", code)
	}
	if len(owner.tokens) == 0 {
		t.Fatal("the CAPTCHA probe never ran")
	}
	for _, token := range owner.tokens {
		if token != "original-token" {
			t.Fatal("the CAPTCHA probe did not receive the request's own token")
		}
	}
}
