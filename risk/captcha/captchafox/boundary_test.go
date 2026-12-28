package captchafox_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
	"github.com/faustbrian/go-identity/risk/captcha/captchafox"
)

// TestCaptchaFoxNewRefusesEachInvalidField refuses every configuration bound
// and borrowed-transport defect before any IO, each with the typed
// configuration error.
func TestCaptchaFoxNewRefusesEachInvalidField(t *testing.T) {
	var calls atomic.Int32
	owner, err := httpclient.New(httpclient.Config{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("unreachable")
	})})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	for name, mutate := range map[string]func(*captchafox.Config){
		"empty user agent":          func(c *captchafox.Config) { c.UserAgent = "" },
		"user agent over 256 bytes": func(c *captchafox.Config) { c.UserAgent = strings.Repeat("a", 257) },
		"user agent control byte":   func(c *captchafox.Config) { c.UserAgent = "golib\ttest" },
		"empty secret":              func(c *captchafox.Config) { c.Secret = nil },
		"secret with space":         func(c *captchafox.Config) { c.Secret = []byte("synthetic provider secret") },
		"response bytes under 1024": func(c *captchafox.Config) { c.ResponseBytes = 1023 },
		"response bytes over 64KiB": func(c *captchafox.Config) { c.ResponseBytes = 64<<10 + 1 },
		"invalid neutral profile":   func(c *captchafox.Config) { c.Profile.MaxConcurrent = 0 },
	} {
		bad := config()
		mutate(&bad)
		if p, err := captchafox.New(bad, owner, wallClock{time.Now().UTC()}); p != nil || !errors.Is(err, captcha.ErrInvalidConfiguration) {
			t.Fatal("invalid configuration admitted", name, err)
		}
	}
	if p, err := captchafox.New(config(), nil, wallClock{time.Now().UTC()}); p != nil || !errors.Is(err, captcha.ErrInvalidConfiguration) {
		t.Fatal("a nil transport owner was admitted", err)
	}
	cleared, err := httpclient.New(httpclient.Config{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("unreachable")
	})})
	if err != nil {
		t.Fatal(err)
	}
	defer cleared.Close()
	var typedNil roundTripFunc
	for name, transport := range map[string]http.RoundTripper{"nil": nil, "typed nil": typedNil} {
		cleared.HTTPClient().Transport = transport
		if p, err := captchafox.New(config(), cleared, wallClock{time.Now().UTC()}); p != nil || !errors.Is(err, captcha.ErrInvalidConfiguration) {
			t.Fatal("a borrowed client without a usable transport was admitted", name, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid construction performed IO")
	}
}

// valueTransport is a round tripper held by value, which can never be nil.
type valueTransport struct{ body string }

func (v valueTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return response(r, v.body), nil
}

// TestCaptchaFoxNewAdmitsAValueTransport admits a non-nilable round tripper
// held by value, and the exchange runs through it.
func TestCaptchaFoxNewAdmitsAValueTransport(t *testing.T) {
	owner, err := httpclient.New(httpclient.Config{Transport: valueTransport{body: validBody}})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	p, err := captchafox.New(config(), owner, wallClock{time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal("a value round tripper was refused", err)
	}
	got, err := p.Verify(context.Background(), input(t))
	bounded, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if closeErr := p.Close(bounded); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || got.Outcome != captcha.OutcomeSolved {
		t.Fatal("the value round tripper did not carry the exchange", err)
	}
}

// TestCaptchaFoxZeroClientRefusesEveryEntryPoint proves a nil or zero Client
// refuses work with typed errors instead of panicking.
func TestCaptchaFoxZeroClientRefusesEveryEntryPoint(t *testing.T) {
	for name, c := range map[string]*captchafox.Client{"nil": nil, "zero": {}} {
		if _, err := c.Verify(context.Background(), input(t)); !errors.Is(err, captcha.ErrInvalidConfiguration) {
			t.Fatal("Verify on an unconstructed client", name, err)
		}
		if _, err := c.Observe(context.Background(), risk.CaptchaVerificationRequest{}); !errors.Is(err, captcha.ErrInvalidConfiguration) {
			t.Fatal("Observe on an unconstructed client", name, err)
		}
		if err := c.Close(context.Background()); !errors.Is(err, captcha.ErrInvalidConfiguration) {
			t.Fatal("Close on an unconstructed client", name, err)
		}
		if _, err := c.CaptchaSecretCredential(risk.EvidenceKey{}); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("credential custody from an unconstructed client", name, err)
		}
	}
	p := client(t, config(), func(r *http.Request) (*http.Response, error) { return response(r, validBody), nil })
	//glippy:ignore nil-context -- a nil context is the refused input under test
	if err := p.Close(nil); !errors.Is(err, captcha.ErrInvalidRequest) {
		t.Fatal("Close accepted a nil context", err)
	}
}

// TestCaptchaFoxCloseReturnsContextErrorWhileAnExchangeDrains proves Close
// gives up at its own deadline while an in-flight exchange still holds
// custody, and a later Close completes once the exchange returns.
func TestCaptchaFoxCloseReturnsContextErrorWhileAnExchangeDrains(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	owner, err := httpclient.New(httpclient.Config{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, errors.New("synthetic interrupted exchange")
	})})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	p, err := captchafox.New(config(), owner, wallClock{time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := p.Verify(context.Background(), input(t))
		done <- err
	}()
	<-entered
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Close(expired); !errors.Is(err, context.Canceled) {
		t.Fatal("Close did not return its own context error while draining", err)
	}
	close(release)
	if err := <-done; !errors.Is(err, captcha.ErrAmbiguousTransport) {
		t.Fatal("an interrupted in-flight exchange was not ambiguous", err)
	}
	bounded, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := p.Close(bounded); err != nil {
		t.Fatal("Close after the drain", err)
	}
}

// TestCaptchaFoxResponseEnvelopeFailuresAreClassified covers the response
// checks before parsing: a response not from the fixed endpoint, throttling
// and a declared oversized body.
func TestCaptchaFoxResponseEnvelopeFailuresAreClassified(t *testing.T) {
	foreign, _ := url.Parse("https://attacker.invalid/siteverify")
	for name, tc := range map[string]struct {
		respond func(*http.Request) *http.Response
		outcome captcha.Outcome
		cause   error
	}{
		"foreign request URL": {func(r *http.Request) *http.Response {
			out := response(r, validBody)
			moved := r.Clone(r.Context())
			moved.URL = foreign
			out.Request = moved
			return out
		}, captcha.OutcomeUnavailable, captcha.ErrProviderUnavailable},
		"throttled": {func(r *http.Request) *http.Response {
			out := response(r, `{"success":false}`)
			out.StatusCode = http.StatusTooManyRequests
			return out
		}, captcha.OutcomeThrottled, captcha.ErrThrottled},
		"declared oversized body": {func(r *http.Request) *http.Response {
			out := response(r, validBody)
			out.ContentLength = 4097
			return out
		}, captcha.OutcomeMalformed, captcha.ErrMalformedResponse},
	} {
		var calls atomic.Int32
		p := client(t, config(), func(r *http.Request) (*http.Response, error) { calls.Add(1); return tc.respond(r), nil })
		got, err := p.Verify(context.Background(), input(t))
		var typed *captcha.VerifyError
		if !errors.Is(err, tc.cause) || !errors.As(err, &typed) || typed.Failure.Transport != captcha.TransportResponded || typed.Failure.Retry != captcha.RetryNever || got.Outcome != tc.outcome || !got.ExpiresAt.IsZero() || calls.Load() != 1 {
			t.Fatal("response envelope failure misclassified or retried", name, err, got.Outcome)
		}
	}
}

// TestCaptchaFoxParserRefusesEachMalformedShape drives every parser refusal
// through the public exchange: each body is malformed, never solved, and is
// not retried.
func TestCaptchaFoxParserRefusesEachMalformedShape(t *testing.T) {
	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = strconv.Quote("timeout-or-duplicate")
	}
	for name, body := range map[string]string{
		"empty body":              ``,
		"array root":              `[]`,
		"key over 32 bytes":       `{"` + strings.Repeat("k", 33) + `":true}`,
		"fifth key":               `{"success":false,"challenge_ts":"2026-10-18T11:59:30Z","hostname":"example.com","error-codes":[],"extra":1}`,
		"numeric success":         `{"success":1}`,
		"numeric challenge time":  `{"success":true,"challenge_ts":1}`,
		"unparsable challenge":    `{"success":true,"challenge_ts":"yesterday"}`,
		"hostname with space":     `{"success":true,"hostname":"example .com"}`,
		"codes not an array":      `{"success":false,"error-codes":"bad-request"}`,
		"seventeen codes":         `{"success":false,"error-codes":[` + strings.Join(seventeen, ",") + `]}`,
		"code starting digit":     `{"success":false,"error-codes":["1bad-request"]}`,
		"uppercase code":          `{"success":false,"error-codes":["Bad-request"]}`,
		"underscore in code":      `{"success":false,"error-codes":["bad_request"]}`,
		"empty code":              `{"success":false,"error-codes":[""]}`,
		"code over 64 bytes":      `{"success":false,"error-codes":["` + strings.Repeat("a", 65) + `"]}`,
		"unterminated codes":      `{"success":false,"error-codes":["bad-request"}`,
		"missing success":         `{"hostname":"example.com"}`,
		"non-string error code":   `{"success":false,"error-codes":[1]}`,
		"non-string hostname":     `{"success":true,"hostname":1}`,
		"object instead of codes": `{"success":false,"error-codes":{}}`,
	} {
		var calls atomic.Int32
		p := client(t, config(), func(r *http.Request) (*http.Response, error) { calls.Add(1); return response(r, body), nil })
		got, err := p.Verify(context.Background(), input(t))
		if !errors.Is(err, captcha.ErrMalformedResponse) || got.Outcome != captcha.OutcomeMalformed || !got.ExpiresAt.IsZero() || calls.Load() != 1 {
			t.Fatal("malformed provider body admitted or misclassified", name, err, got.Outcome)
		}
	}
}

// TestCaptchaFoxConfigRefusesSerialization keeps the secret-bearing Config out
// of JSON and text encodings.
func TestCaptchaFoxConfigRefusesSerialization(t *testing.T) {
	c := config()
	if out, err := json.Marshal(c); !errors.Is(err, captcha.ErrInvalidRequest) || out != nil {
		t.Fatal("Config serialized to JSON", err)
	}
	if out, err := c.MarshalText(); !errors.Is(err, captcha.ErrInvalidRequest) || out != nil {
		t.Fatal("Config serialized to text", err)
	}
}
