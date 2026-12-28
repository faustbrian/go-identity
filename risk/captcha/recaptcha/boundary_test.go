package recaptcha_test

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
	"github.com/faustbrian/go-identity/risk/captcha/recaptcha"
)

// valueTransport is a RoundTripper held by value, which is never a missing
// dependency even though reflection cannot ask it about nil.
type valueTransport struct{}

func (valueTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return response(r, validBody), nil
}

func TestRecaptchaNewRefusesEachInvalidField(t *testing.T) {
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
	for name, edit := range map[string]func(*recaptcha.Config){
		"endpoint":             func(c *recaptcha.Config) { c.Endpoint = "https://www.recaptcha.net/recaptcha/api/siteverify" },
		"provider":             func(c *recaptcha.Config) { c.Profile.Provider = "turnstile" },
		"empty user agent":     func(c *recaptcha.Config) { c.UserAgent = "" },
		"long user agent":      func(c *recaptcha.Config) { c.UserAgent = strings.Repeat("a", 257) },
		"control user agent":   func(c *recaptcha.Config) { c.UserAgent = "agent\n" },
		"empty secret":         func(c *recaptcha.Config) { c.Secret = nil },
		"long secret":          func(c *recaptcha.Config) { c.Secret = []byte(strings.Repeat("s", 4097)) },
		"space in secret":      func(c *recaptcha.Config) { c.Secret = []byte("synthetic secret") },
		"non-ASCII secret":     func(c *recaptcha.Config) { c.Secret = []byte("synthetic\x7fsecret") },
		"small response bound": func(c *recaptcha.Config) { c.ResponseBytes = 1023 },
		"large response bound": func(c *recaptcha.Config) { c.ResponseBytes = 64<<10 + 1 },
		"neutral profile":      func(c *recaptcha.Config) { c.Profile.MaxConcurrent = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config()
			edit(&cfg)
			provider, err := recaptcha.New(cfg, transport(t, valid), wallClock{})
			if !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
				t.Fatal("an invalid configuration was admitted", err)
			}
		})
	}
	if provider, err := recaptcha.New(config(), nil, wallClock{}); !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
		t.Fatal("a missing HTTP owner was admitted", err)
	}
	if provider, err := recaptcha.New(config(), transport(t, roundTripFunc(nil)), wallClock{}); !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
		t.Fatal("a nil function RoundTripper was admitted", err)
	}
	cleared, err := httpclient.New(httpclient.Config{Transport: valid})
	if err != nil {
		t.Fatal(err)
	}
	defer cleared.Close()
	cleared.HTTPClient().Transport = nil
	if provider, err := recaptcha.New(config(), cleared, wallClock{}); !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
		t.Fatal("an HTTP owner whose transport was cleared was admitted", err)
	}
	provider, err := recaptcha.New(config(), transport(t, valueTransport{}), wallClock{time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)})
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

func TestRecaptchaNilClientRefusesEveryEntryPoint(t *testing.T) {
	var c *recaptcha.Client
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

func TestRecaptchaConfigRefusesSerialization(t *testing.T) {
	if data, err := json.Marshal(config()); !errors.Is(err, captcha.ErrInvalidRequest) || data != nil {
		t.Fatal("a configuration holding a secret was JSON encoded", err)
	}
	var text encoding.TextMarshaler = config()
	if data, err := text.MarshalText(); !errors.Is(err, captcha.ErrInvalidRequest) || data != nil {
		t.Fatal("a configuration holding a secret was text encoded", err)
	}
}

func TestRecaptchaObserverSeesTheOutcomeAndCannotBreakVerification(t *testing.T) {
	var seen []recaptcha.Observation
	cfg := config()
	cfg.Observe = func(_ context.Context, o recaptcha.Observation) { seen = append(seen, o) }
	p := client(t, cfg, func(r *http.Request) (*http.Response, error) { return response(r, validBody), nil })
	if _, err := p.Verify(context.Background(), input(t)); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0].Outcome != captcha.OutcomeSolved || seen[0].Transport != captcha.TransportResponded || seen[0].Duration < 0 {
		t.Fatal("the observer did not see the solved exchange", seen)
	}
	cfg.Observe = func(context.Context, recaptcha.Observation) { panic("synthetic observer failure") }
	panicking := client(t, cfg, func(r *http.Request) (*http.Response, error) { return response(r, validBody), nil })
	if got, err := panicking.Verify(context.Background(), input(t)); err != nil || got.Outcome != captcha.OutcomeSolved {
		t.Fatal("a panicking observer changed the result", err)
	}
}

func TestRecaptchaResponseFromAnotherURLOrOverDeclaredLengthIsRefused(t *testing.T) {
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

func TestRecaptchaCloseReportsItsDeadlineWhileAnExchangeHolds(t *testing.T) {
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

func TestRecaptchaMalformedFieldsAreRefused(t *testing.T) {
	// Each body is one of two parseable baselines with exactly one field
	// changed, so the named field alone causes the refusal.
	const failed = `{"success":false,"error-codes":["timeout-or-duplicate"]}`
	verify := func(t *testing.T, body string) (captcha.ProviderResult, error) {
		t.Helper()
		p := client(t, config(), func(r *http.Request) (*http.Response, error) { return response(r, body), nil })
		return p.Verify(context.Background(), input(t))
	}
	if got, err := verify(t, validBody); err != nil || got.Outcome != captcha.OutcomeSolved {
		t.Fatal("the success baseline was not solved", got.Outcome, err)
	}
	if got, err := verify(t, failed); !errors.Is(err, captcha.ErrInvalidToken) || got.Outcome != captcha.OutcomeRejected {
		t.Fatal("the failure baseline was not a plain rejection", got.Outcome, err)
	}
	long := func(n int) string { return strings.Repeat("a", n) }
	solved := func(old, new string) string {
		if !strings.Contains(validBody, old) {
			t.Fatal("the success baseline lacks", old)
		}
		return strings.Replace(validBody, old, new, 1)
	}
	codes := func(list string) string { return strings.Replace(failed, `["timeout-or-duplicate"]`, list, 1) }
	for name, body := range map[string]string{
		"empty body":           ``,
		"array body":           `[]`,
		"empty challenge time": solved(`"2026-10-18T11:59:30Z"`, `""`),
		"unparsed challenge":   solved(`"2026-10-18T11:59:30Z"`, `"yesterday"`),
		"hostname space":       solved(`"example.com"`, `"example com"`),
		"hostname length":      solved(`"example.com"`, `"`+long(254)+`"`),
		"action alphabet":      solved(`"account/signup"`, `"account.signup"`),
		"action length":        solved(`"account/signup"`, `"`+long(65)+`"`),
		"success missing":      solved(`"success":true,`, ``),
		"codes not an array":   codes(`"bad-request"`),
		"too many codes":       codes(`[` + strings.TrimSuffix(strings.Repeat(`"bad-request",`, 17), ",") + `]`),
		"codes not closed":     codes(`["bad-request"}`),
		"code first byte":      codes(`["1bad-request"]`),
		"code alphabet":        codes(`["bad_request"]`),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := verify(t, body)
			if !errors.Is(err, captcha.ErrMalformedResponse) || got.Outcome != captcha.OutcomeMalformed || !got.ExpiresAt.IsZero() {
				t.Fatal("a malformed Site Verify field was accepted", got.Outcome, err)
			}
			// An unsafe code token never reaches native evidence, unlike a safe
			// unknown code, which the client keeps and refuses later.
			if strings.HasPrefix(name, "code ") && (got.Evidence.Recaptcha != nil && got.Evidence.Recaptcha.ErrorCodesAvailable || len(got.Evidence.ReasonCodes) != 0) {
				t.Fatal("an unsafe provider code reached native evidence", got.Evidence.ReasonCodes)
			}
		})
	}
}
