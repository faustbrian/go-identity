package otphttp

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

type internalShared struct{ *memory.Store }

func (*internalShared) Name() string { return "test-only" }
func (s *internalShared) AdmitStrict(ctx context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	p := r.Policy
	r.Policy, _ = ratelimit.NewPolicy(ratelimit.PolicySpec{ID: p.ID(), Revision: p.Revision(), Algorithm: p.Algorithm(), Capacity: p.Capacity(), Period: p.Period(), Consistency: ratelimit.ConsistencyProcessLocal})
	return s.Store.AdmitStrict(ctx, r)
}

func TestSendPipelineRefusesAMissingPipeline(t *testing.T) {
	for _, p := range []*sendPipeline{nil, {}} {
		if h, err := p.WithOperationMiddleware(nil); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("a missing send pipeline accepted middleware", err)
		}
	}
}

func TestSendPublicErrorNamesItsCode(t *testing.T) {
	if got := sendPublicError("rate_limited").Error(); got != "rate_limited" {
		t.Fatal("send public error renamed its code", got)
	}
}

func TestSendLocalizationKeepsTheMachineEnvelopeWithoutARequest(t *testing.T) {
	l := &sendLocalization{}
	w := httptest.NewRecorder()
	if l.writeError(w, nil, &sendAttempt{}, 503, "unavailable") || w.Body.Len() != 0 || len(w.Header()) != 0 {
		t.Fatal("send localization wrote without a request")
	}
}

func TestSendRefusesAMismatchedPasswordResetSelection(t *testing.T) {
	store, _ := memory.New(memory.Options{MaxKeys: 16, Shards: 1})
	t.Cleanup(func() { store.Close() })
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: &internalShared{store}, Namespace: "reset-selection", Now: time.Now, IdentifierKey: [32]byte{1}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	// A reset selection for another target is refused by the selection check;
	// a nil selection for the reset target is refused by the owner check.
	for _, target := range []string{"identity.otp.signin", "identity.otp.password-reset"} {
		c := EmailSigninSendConfig{Service: &passwordResetSendSelection{}, Rate: rate, Now: time.Now, MaximumDuration: time.Second, TargetID: target}
		if target == "identity.otp.password-reset" {
			var selection *passwordResetSendSelection
			c.Service = selection
		}
		if h, err := newSigninSendHandlerSelected(c, nil, nil, nil); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("a mismatched password reset selection built a send handler", target, err)
		}
	}
}
