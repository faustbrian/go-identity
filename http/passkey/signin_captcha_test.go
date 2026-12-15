package passkeyhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passkey "github.com/faustbrian/go-passkey"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

// These doubles observe only the native transport boundary and deny completion.
// They do not manufacture CAPTCHA evidence, risk authority or authentication.
type signinCaptchaOwner struct {
	*deniedSignin
	trace        *[]string
	identified   passkey.SigninCompletion
	discoverable passkey.DiscoverableSigninCompletion
	borrowed     []byte
	token        string
	captchaCalls int
	sourceError  error
	foreign      bool
}

var _ SigninCaptchaService = (*signinCaptchaOwner)(nil)

func (o *signinCaptchaOwner) SigninRateSource(_ context.Context, r passkey.SigninCeremonyRateRequest) (passkey.CeremonyRateSource, error) {
	*o.trace = append(*o.trace, "source")
	o.sources++
	source := passkey.CeremonyRateSource{Kind: passkey.RateSourceIdentifier, Identifier: r.Identifier, CeremonyID: r.CeremonyID, Lifetime: 5 * time.Minute}
	if o.foreign {
		source.Identifier = "foreign@example.invalid"
	}
	return source, o.sourceError
}

func (o *signinCaptchaOwner) DiscoverableSigninRateSource(_ context.Context, r passkey.DiscoverableCeremonyRateRequest) (passkey.CeremonyRateSource, error) {
	*o.trace = append(*o.trace, "source")
	o.sources++
	source := passkey.CeremonyRateSource{Kind: passkey.RateSourceAnonymousFlow, AnonymousFlowID: r.FlowID, CeremonyID: r.CeremonyID, Lifetime: 5 * time.Minute}
	if o.foreign {
		source.AnonymousFlowID = "AAAAAAAAAAAAAAAAAAAABA"
	}
	return source, o.sourceError
}

func (o *signinCaptchaOwner) SigninWithCaptcha(_ context.Context, r passkey.SigninCompletion, token []byte) (passkey.SigninResult, error) {
	o.identified = r
	return o.denyCaptcha(token)
}

func (o *signinCaptchaOwner) DiscoverableSigninWithCaptcha(_ context.Context, r passkey.DiscoverableSigninCompletion, token []byte) (passkey.SigninResult, error) {
	o.discoverable = r
	return o.denyCaptcha(token)
}

func (o *signinCaptchaOwner) denyCaptcha(token []byte) (passkey.SigninResult, error) {
	*o.trace = append(*o.trace, "captcha")
	o.captchaCalls++
	o.token, o.borrowed = string(token), token
	return passkey.SigninResult{}, identity.ForbiddenError{}
}

type signinCaptchaRates struct {
	*parserRates
	trace *[]string
	deny  bool
}

func (b *signinCaptchaRates) AdmitAtomicStrict(ctx context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	stage := "challenge"
	if len(r.Requests) == 1 {
		stage = "ip"
	}
	*b.trace = append(*b.trace, stage)
	if b.deny && stage == "challenge" {
		return ratelimit.AtomicBatchDecision{}, errors.New("synthetic shared rate failure")
	}
	return b.parserRates.AdmitAtomicStrict(ctx, r)
}

func signinCaptchaFixture(t *testing.T) (SigninConfig, *signinCaptchaOwner, *signinCaptchaRates, *http.Cookie, *http.Cookie) {
	t.Helper()
	c, ordinary, flow, device := signinFixture(t)
	trace := []string{}
	owner := &signinCaptchaOwner{deniedSignin: ordinary, trace: &trace}
	c.Service, c.Discoverable = owner, true
	store, err := memory.New(memory.Options{MaxKeys: 512, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	backend := &signinCaptchaRates{parserRates: &parserRates{store}, trace: &trace}
	c.VerificationRate, err = identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: backend, Namespace: "passkey-captcha-http", Key: [32]byte{4}, Now: c.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.VerificationRate.Close() })
	return c, owner, backend, flow, device
}

func signinCaptchaBody(discoverable bool, field string) string {
	mode := `"mode":"identified","identifier":"Person@Example.Invalid"`
	if discoverable {
		mode = `"mode":"discoverable"`
	}
	return `{` + mode + `,"flowID":"AAAAAAAAAAAAAAAAAAAAAQ","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{"id":"synthetic-assertion"}` + field + `}`
}

func TestSigninCaptchaPreservesOriginalCompletionAndAdmissionOrder(t *testing.T) {
	for _, discoverable := range []bool{false, true} {
		t.Run(map[bool]string{false: "identified", true: "discoverable"}[discoverable], func(t *testing.T) {
			c, owner, _, flow, device := signinCaptchaFixture(t)
			h, err := NewSigninVerifyHandlerWithCaptcha(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signinRequest("signin-verify", signinCaptchaBody(discoverable, `,"captchaToken":"  synthetic-É-response  "`), flow, device))
			if w.Code != http.StatusForbidden || owner.captchaCalls != 1 || owner.completions != 0 || !reflect.DeepEqual(*owner.trace, []string{"ip", "source", "challenge", "captcha"}) {
				t.Fatalf("selected completion changed admission or fell back: status %d, stages %v", w.Code, *owner.trace)
			}
			request := owner.identified.SigninRequest
			ceremony, response := owner.identified.CeremonyID, owner.identified.Response
			if discoverable {
				r := owner.discoverable.DiscoverableSigninRequest
				request = passkey.SigninRequest{CommandID: r.CommandID, FlowID: r.FlowID, Cookie: r.Cookie, Origin: r.Origin, Network: r.Network, Device: r.Device, CorrelationID: r.CorrelationID}
				ceremony, response = owner.discoverable.CeremonyID, owner.discoverable.Response
			} else if request.Identifier != "person@example.invalid" {
				t.Fatal("selected completion changed canonical identified input")
			}
			cookie, err := request.Cookie.Reveal()
			if err != nil || cookie != flow.Value || request.CommandID != "AAAAAAAAAAAAAAAAAAAAAg" || request.FlowID != "AAAAAAAAAAAAAAAAAAAAAQ" || request.CorrelationID != string(request.CommandID) || request.Origin != string(c.Origin) || request.Network != "198.51.100.7" || request.Device == "" || ceremony != "AAAAAAAAAAAAAAAAAAAAAw" || string(response) != `{"id":"synthetic-assertion"}` {
				t.Fatal("selected completion replaced original flow, source or assertion custody")
			}
			if owner.token != "  synthetic-É-response  " || len(owner.borrowed) == 0 || !bytes.Equal(owner.borrowed, make([]byte, len(owner.borrowed))) {
				t.Fatal("opaque input was normalized or borrowed bytes survived completion")
			}
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), "captcha") || strings.Contains(w.Body.String(), "synthetic") {
				t.Fatal("denied completion disclosed CAPTCHA or acquired credentials")
			}
		})
	}
}

func TestSigninCaptchaHasClosedInputAndByteBounds(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		valid       bool
	}{
		{"missing", "", false},
		{"null", `,"captchaToken":null`, false},
		{"empty", `,"captchaToken":""`, false},
		{"not string", `,"captchaToken":true`, false},
		{"duplicate", `,"captchaToken":"one","captchaToken":"two"`, false},
		{"unknown", `,"captchaToken":"one","remember":false`, false},
		{"one byte", `,"captchaToken":"a"`, true},
		{"maximum UTF8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, true},
		{"oversize UTF8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, _, flow, device := signinCaptchaFixture(t)
			h, err := NewSigninVerifyHandlerWithCaptcha(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signinRequest("signin-verify", signinCaptchaBody(false, tc.field), flow, device))
			want, calls := http.StatusBadRequest, 0
			if tc.valid {
				want, calls = http.StatusForbidden, 1
			}
			if w.Code != want || owner.captchaCalls != calls || owner.sources != calls || owner.completions != 0 || !tc.valid && len(*owner.trace) != 0 {
				t.Fatalf("closed input reached the wrong stage: status %d, want %d, stages %v", w.Code, want, *owner.trace)
			}
		})
	}
}

func TestSigninCaptchaKeepsDefaultVerificationAndOptionsUnchanged(t *testing.T) {
	c, owner, _, flow, device := signinCaptchaFixture(t)
	ordinary, err := NewSigninVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	ordinary.ServeHTTP(w, signinRequest("signin-verify", signinCaptchaBody(false, `,"captchaToken":"synthetic-response"`), flow, device))
	if w.Code != http.StatusBadRequest || owner.sources != 0 || owner.captchaCalls != 0 || owner.completions != 0 {
		t.Fatal("default verification accepted unselected CAPTCHA")
	}
	w = httptest.NewRecorder()
	ordinary.ServeHTTP(w, signinRequest("signin-verify", signinCaptchaBody(false, ""), flow, device))
	if w.Code != http.StatusForbidden || owner.completions != 1 || owner.captchaCalls != 0 {
		t.Fatal("default verification selected optional completion")
	}
	options, err := NewSigninOptionsHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{` ,"captchaToken":"synthetic-response"`, ""} {
		w = httptest.NewRecorder()
		options.ServeHTTP(w, signinRequest("signin-options", `{"mode":"identified","identifier":"person@example.invalid","flowID":"AAAAAAAAAAAAAAAAAAAAAQ"`+field+`}`, flow, device))
		want := http.StatusBadRequest
		if field == "" {
			want = http.StatusForbidden
		}
		if w.Code != want || owner.captchaCalls != 0 {
			t.Fatal("CAPTCHA completion capability changed options selection")
		}
	}
	if owner.options != 1 {
		t.Fatal("options did not retain its original native owner")
	}
}

func TestSigninCaptchaRequiresSameNativeOwner(t *testing.T) {
	c, ordinary, _, _ := signinFixture(t)
	var typedNil *signinCaptchaOwner
	for _, owner := range []SigninService{nil, ordinary, typedNil} {
		c.Service = owner
		if h, err := NewSigninVerifyHandlerWithCaptcha(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("selected CAPTCHA accepted a missing or ordinary-only service")
		}
	}
}

func TestSigninCaptchaRetainsSourceRateAndBrowserDenials(t *testing.T) {
	for _, mode := range []string{"source denied", "foreign source", "shared rate unavailable", "foreign origin", "missing flow", "missing device", "unselected discovery"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, rate, flow, device := signinCaptchaFixture(t)
			body := signinCaptchaBody(false, `,"captchaToken":"synthetic-response"`)
			want := http.StatusForbidden
			switch mode {
			case "source denied":
				owner.sourceError = identity.ForbiddenError{}
			case "foreign source":
				owner.foreign, want = true, http.StatusServiceUnavailable
			case "shared rate unavailable":
				rate.deny, want = true, http.StatusServiceUnavailable
			case "missing flow":
				flow, want = nil, http.StatusBadRequest
			case "missing device":
				device, want = nil, http.StatusBadRequest
			case "unselected discovery":
				c.Discoverable, want = false, http.StatusBadRequest
				body = signinCaptchaBody(true, `,"captchaToken":"synthetic-response"`)
			}
			h, err := NewSigninVerifyHandlerWithCaptcha(c)
			if err != nil {
				t.Fatal(err)
			}
			r := signinRequest("signin-verify", body, flow, device)
			if mode == "foreign origin" {
				r.Header.Set("Origin", "https://foreign.example")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || owner.captchaCalls != 0 || owner.completions != 0 {
				t.Fatalf("selected CAPTCHA bypassed existing denial: status %d, want %d", w.Code, want)
			}
		})
	}
}

func TestSigninCaptchaClearsBorrowedTokenWhenMiddlewareRejects(t *testing.T) {
	c, owner, _, flow, device := signinCaptchaFixture(t)
	var borrowed []byte
	h, err := NewSigninVerifyHandlerWithCaptchaAndMiddleware(c, []identityhttp.MiddlewareDescriptor{transportHook(identityhttp.MiddlewareBeforeHandler, func(w http.ResponseWriter, r *http.Request, _ http.Handler) {
		borrowed = requestDelivery(r).captcha
		reject(w, r, identityhttp.ErrUnavailable)
	})})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, signinRequest("signin-verify", signinCaptchaBody(false, `,"captchaToken":"synthetic-response"`), flow, device))
	if w.Code != http.StatusServiceUnavailable || owner.captchaCalls != 0 || len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("middleware denial retained borrowed CAPTCHA bytes or reached completion")
	}
}

func FuzzSigninCaptchaTokenBounds(f *testing.F) {
	for _, seed := range []string{"", "synthetic-response", "  synthetic-é  ", strings.Repeat("x", 8192), strings.Repeat("é", 4097)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		if len(token) > 16384 || !utf8.ValidString(token) {
			t.Skip()
		}
		raw, err := json.Marshal(token)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		decoded, err := decodeSigninCaptcha(raw)
		defer clear(decoded)
		valid := len(token) > 0 && len(token) <= 8192
		if valid && (err != nil || string(decoded) != token) || !valid && (err == nil || len(decoded) != 0) {
			t.Fatal("opaque CAPTCHA byte bound or preservation changed")
		}
	})
}
