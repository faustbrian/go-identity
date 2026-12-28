package turnstile_test

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
	"github.com/faustbrian/go-identity/risk/captcha/turnstile"
)

// valueTransport is a RoundTripper held by value, which is never a missing
// dependency even though reflection cannot ask it about nil.
type valueTransport struct{}

func (valueTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return response(r, validBody), nil
}

func TestTurnstileNewRefusesEachInvalidField(t *testing.T) {
	transport := func(t *testing.T, rt http.RoundTripper) *httpclient.Client {
		t.Helper()
		owner, err := httpclient.New(httpclient.Config{Transport: rt})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = owner.Close() })
		return owner
	}
	valid := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Error("an invalid configuration performed provider I/O")
		return response(r, validBody), nil
	})
	for name, edit := range map[string]func(*turnstile.Config){
		"endpoint":             func(c *turnstile.Config) { c.Endpoint = "https://challenges.cloudflare.com/turnstile/v1/siteverify" },
		"empty user agent":     func(c *turnstile.Config) { c.UserAgent = "" },
		"long user agent":      func(c *turnstile.Config) { c.UserAgent = strings.Repeat("a", 257) },
		"control user agent":   func(c *turnstile.Config) { c.UserAgent = "agent\n" },
		"empty secret":         func(c *turnstile.Config) { c.Secret = nil },
		"long secret":          func(c *turnstile.Config) { c.Secret = []byte(strings.Repeat("s", 4097)) },
		"space in secret":      func(c *turnstile.Config) { c.Secret = []byte("synthetic secret") },
		"non-ASCII secret":     func(c *turnstile.Config) { c.Secret = []byte("synthetic\x7fsecret") },
		"small response bound": func(c *turnstile.Config) { c.ResponseBytes = 1023 },
		"large response bound": func(c *turnstile.Config) { c.ResponseBytes = 64<<10 + 1 },
		"cdata alphabet":       func(c *turnstile.Config) { c.Profile.ExpectedCData.Value = "synthetic.cdata" },
		"cdata length":         func(c *turnstile.Config) { c.Profile.ExpectedCData.Value = strings.Repeat("c", 256) },
		"neutral profile":      func(c *turnstile.Config) { c.Profile.MaxConcurrent = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config()
			edit(&cfg)
			provider, err := turnstile.New(cfg, transport(t, valid), wallClock{})
			if !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
				t.Fatal("an invalid configuration was admitted", err)
			}
		})
	}
	if provider, err := turnstile.New(config(), nil, wallClock{}); !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
		t.Fatal("a missing HTTP owner was admitted", err)
	}
	if provider, err := turnstile.New(config(), transport(t, roundTripFunc(nil)), wallClock{}); !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
		t.Fatal("a nil function RoundTripper was admitted", err)
	}
	cleared, err := httpclient.New(httpclient.Config{Transport: valid})
	if err != nil {
		t.Fatal(err)
	}
	defer cleared.Close()
	cleared.HTTPClient().Transport = nil
	if provider, err := turnstile.New(config(), cleared, wallClock{}); !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
		t.Fatal("an HTTP owner whose transport was cleared was admitted", err)
	}
	provider, err := turnstile.New(config(), transport(t, valueTransport{}), wallClock{time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal("a by-value RoundTripper was refused", err)
	}
	if got, err := provider.Verify(context.Background(), input(t)); err != nil || got.Outcome != captcha.OutcomeSolved {
		t.Fatal("a by-value RoundTripper did not carry the exchange", err)
	}
	if err := provider.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTurnstileNilClientRefusesEveryEntryPoint(t *testing.T) {
	var c *turnstile.Client
	if _, err := c.Verify(context.Background(), input(t)); !errors.Is(err, captcha.ErrInvalidConfiguration) {
		t.Fatal("a nil client verified", err)
	}
	if _, err := c.Observe(context.Background(), risk.CaptchaVerificationRequest{}); !errors.Is(err, captcha.ErrInvalidConfiguration) {
		t.Fatal("a nil client observed", err)
	}
	if err := c.Close(context.Background()); !errors.Is(err, captcha.ErrInvalidConfiguration) {
		t.Fatal("a nil client closed", err)
	}
	if _, err := c.CaptchaSecretCredential(risk.EvidenceKey{}); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("a nil client released credential custody", err)
	}
	p := client(t, config(), func(r *http.Request) (*http.Response, error) { return response(r, validBody), nil })
	var missing context.Context
	if err := p.Close(missing); !errors.Is(err, captcha.ErrInvalidRequest) {
		t.Fatal("Close accepted a nil context", err)
	}
}

func TestTurnstileConfigRefusesSerialization(t *testing.T) {
	if data, err := json.Marshal(config()); !errors.Is(err, captcha.ErrInvalidRequest) || data != nil {
		t.Fatal("a configuration holding a secret was JSON encoded", err)
	}
	var text encoding.TextMarshaler = config()
	if data, err := text.MarshalText(); !errors.Is(err, captcha.ErrInvalidRequest) || data != nil {
		t.Fatal("a configuration holding a secret was text encoded", err)
	}
}

func TestTurnstileProviderCharacterLimitAppliesBeyondTheNeutralByteBound(t *testing.T) {
	cfg := config()
	cfg.Profile.MaxTokenBytes = 8192
	var requests atomic.Int32
	p := client(t, cfg, func(r *http.Request) (*http.Response, error) { requests.Add(1); return response(r, validBody), nil })
	r := input(t)
	r.Token = []byte(strings.Repeat("x", 2049))
	got, err := p.Verify(context.Background(), r)
	var failure *captcha.VerifyError
	if !errors.Is(err, captcha.ErrInvalidToken) || !errors.As(err, &failure) || failure.Failure.Transport != captcha.TransportNotSent || failure.Failure.Retry != captcha.RetryNewChallenge || got.Outcome != captcha.OutcomeRejected || requests.Load() != 0 {
		t.Fatal("a token over Cloudflare's 2048-character limit reached the provider", err)
	}
	r.Token = []byte(strings.Repeat("x", 2048))
	if got, err := p.Verify(context.Background(), r); err != nil || got.Outcome != captcha.OutcomeSolved || requests.Load() != 1 {
		t.Fatal("a token at the character limit was refused", err)
	}
}

func TestTurnstileObserverSeesTheOutcomeAndCannotBreakVerification(t *testing.T) {
	var seen []turnstile.Observation
	cfg := config()
	cfg.Observe = func(_ context.Context, o turnstile.Observation) { seen = append(seen, o) }
	p := client(t, cfg, func(r *http.Request) (*http.Response, error) { return response(r, validBody), nil })
	if _, err := p.Verify(context.Background(), input(t)); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0].Outcome != captcha.OutcomeSolved || seen[0].Transport != captcha.TransportResponded || seen[0].Duration < 0 {
		t.Fatal("the observer did not see the solved exchange", seen)
	}
	cfg.Observe = func(context.Context, turnstile.Observation) { panic("synthetic observer failure") }
	panicking := client(t, cfg, func(r *http.Request) (*http.Response, error) { return response(r, validBody), nil })
	if got, err := panicking.Verify(context.Background(), input(t)); err != nil || got.Outcome != captcha.OutcomeSolved {
		t.Fatal("a panicking observer changed the result", err)
	}
}

func TestTurnstileResponseFromAnotherURLOrOverDeclaredLengthIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		edit    func(*http.Response)
		outcome captcha.Outcome
		cause   error
	}{
		"other URL": {func(r *http.Response) {
			other, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://attacker.invalid/siteverify", nil)
			r.Request = other
		}, captcha.OutcomeUnavailable, captcha.ErrProviderUnavailable},
		"declared length": {func(r *http.Response) { r.ContentLength = 4097 }, captcha.OutcomeMalformed, captcha.ErrMalformedResponse},
	} {
		t.Run(name, func(t *testing.T) {
			p := client(t, config(), func(r *http.Request) (*http.Response, error) {
				result := response(r, validBody)
				tc.edit(result)
				return result, nil
			})
			got, err := p.Verify(context.Background(), input(t))
			if !errors.Is(err, tc.cause) || got.Outcome != tc.outcome || !got.ExpiresAt.IsZero() {
				t.Fatal("a misattributed or oversized response became usable", err)
			}
		})
	}
}

func TestTurnstileMalformedFieldsAreRefused(t *testing.T) {
	// Each body below is this parseable baseline plus one field, so the named
	// field alone causes the refusal.
	baseline := client(t, config(), func(r *http.Request) (*http.Response, error) { return response(r, `{"success":true}`), nil })
	if _, err := baseline.Verify(context.Background(), input(t)); errors.Is(err, captcha.ErrMalformedResponse) {
		t.Fatal("the one-field baseline was refused as malformed", err)
	}
	rejected := client(t, config(), func(r *http.Request) (*http.Response, error) {
		return response(r, `{"success":false,"error-codes":["timeout-or-duplicate"]}`), nil
	})
	if got, err := rejected.Verify(context.Background(), input(t)); !errors.Is(err, captcha.ErrInvalidToken) || got.Outcome != captcha.OutcomeRejected {
		t.Fatal("the failure baseline was not a plain rejection", got.Outcome, err)
	}
	long := func(n int) string { return strings.Repeat("a", n) }
	for name, body := range map[string]string{
		"array body":             `[]`,
		"empty challenge time":   `{"success":true,"challenge_ts":""}`,
		"unparsed challenge":     `{"success":true,"challenge_ts":"yesterday"}`,
		"hostname type":          `{"success":true,"hostname":5}`,
		"hostname space":         `{"success":true,"hostname":"example com"}`,
		"hostname length":        `{"success":true,"hostname":"` + long(254) + `"}`,
		"action alphabet":        `{"success":true,"action":"sign.up"}`,
		"action length":          `{"success":true,"action":"` + long(33) + `"}`,
		"cdata alphabet":         `{"success":true,"cdata":"c.d"}`,
		"cdata length":           `{"success":true,"cdata":"` + long(256) + `"}`,
		"success missing":        `{"challenge_ts":"2026-10-18T11:59:30Z","error-codes":[]}`,
		"success with codes":     `{"success":true,"error-codes":["internal-error"]}`,
		"failure without codes":  `{"success":false}`,
		"codes not an array":     `{"success":false,"error-codes":"bad-request"}`,
		"too many codes":         `{"success":false,"error-codes":[` + strings.TrimSuffix(strings.Repeat(`"bad-request",`, 17), ",") + `]}`,
		"codes not closed":       `{"success":false,"error-codes":["bad-request"}`,
		"metadata not an object": `{"success":true,"metadata":[]}`,
		"empty ephemeral ID":     `{"success":true,"metadata":{"ephemeral_id":""}}`,
		"metadata not closed":    `{"success":true,"metadata":{"ephemeral_id":"a"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			p := client(t, config(), func(r *http.Request) (*http.Response, error) { return response(r, body), nil })
			got, err := p.Verify(context.Background(), input(t))
			if !errors.Is(err, captcha.ErrMalformedResponse) || got.Outcome != captcha.OutcomeMalformed || !got.ExpiresAt.IsZero() {
				t.Fatal("a malformed Siteverify field was accepted", got.Outcome, err)
			}
		})
	}
}

func TestTurnstileCloseReportsItsDeadlineWhileAnExchangeHolds(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	p := client(t, config(), func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, errors.New("synthetic released exchange")
	})
	done := make(chan error, 1)
	go func() { _, err := p.Verify(context.Background(), input(t)); done <- err }()
	<-entered
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Close(expired); !errors.Is(err, context.Canceled) {
		t.Fatal("Close did not report its own deadline while an exchange held custody", err)
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("the held exchange became a success")
	}
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if err := p.Close(ctx); err != nil {
		t.Fatal("a repeated Close did not complete the drain", err)
	}
}
