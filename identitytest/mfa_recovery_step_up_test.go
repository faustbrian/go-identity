package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestMFARecoveryStepUpSendsExactRecoveryPurposeAndOriginalCustody(t *testing.T) {
	for _, code := range []string{"000123", "00001234"} {
		t.Run(fmt.Sprint(len(code)), func(t *testing.T) {
			input := recoveryStepUpTestRequest(t)
			input.Code = code
			origin, _ := url.Parse(input.Origin)
			cookie, err := originalRefreshCookie(input.Session, origin)
			if err != nil {
				t.Fatal("could not select original fixture cookie")
			}
			var calls int
			body := &recoveryStepUpTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
			client := &http.Client{Transport: recoveryStepUpTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				wire, err := io.ReadAll(r.Body)
				_ = r.Body.Close()
				if err != nil || r.Method != http.MethodPost || r.URL.String() != input.Origin+"/v1/mfa/totp-verify" || r.URL.ForceQuery || r.GetBody != nil || r.ContentLength != int64(len(wire)) || len(r.Trailer) != 0 {
					t.Error("step-up changed the native POST or enabled replay")
				}
				var got map[string]string
				want := map[string]string{"commandID": input.CommandID, "factorID": input.FactorID, "code": code, "purpose": "identity.mfa.recovery-regenerate"}
				if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) {
					t.Error("step-up changed exact original action, factor, code or fixed recovery purpose")
				}
				if r.Header.Get("Origin") != input.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || r.Header.Get("X-MFA-Variant") != "step-up" || len(r.Header.Values("X-MFA-Variant")) != 1 || len(r.Header.Values("X-CSRF-Token")) != 1 {
					t.Error("step-up changed singleton variant, native CSRF or Origin")
				}
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].Value != cookie.Value || r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("step-up replaced original adopted cookie or added authority/key")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: body, Request: r}, nil
			})}
			wire, err := mfaRecoveryStepUpBody(input)
			if err != nil {
				t.Fatal("valid selected step-up intent rejected")
			}
			response, err := sendMFARecoveryStepUp(t, t.Context(), client, origin, input.CSRF, cookie, wire)
			if err != nil || response == nil || body.reads != 0 || body.closes != 0 || calls != 1 || input.Code != code {
				t.Fatal("step-up consumed native response, changed borrowed code or retried")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestMFARecoveryStepUpPreservesUnreadNativeResponsesAndForeignJar(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 409, 421, 429, 503, 301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			input := recoveryStepUpTestRequest(t)
			origin, _ := url.Parse(input.Origin)
			cookie, err := originalRefreshCookie(input.Session, origin)
			if err != nil {
				t.Fatal("could not select original fixture cookie")
			}
			jar, _ := cookiejar.New(nil)
			jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-foreign-current", Path: "/", Secure: true}, {Name: "__Host-identity_device", Value: "synthetic-foreign-companion", Path: "/", Secure: true}})
			foreign := &recoveryStepUpTestJar{jar: jar}
			input.Client.Jar = foreign
			before := jar.Cookies(origin)
			var calls, redirects int
			input.Client.Timeout = time.Second
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport := input.Client.Transport
			ctx, cancel, client := newLoginClient(t, t.Context(), input.Client, originalTransport.(*http.Transport))
			defer cancel()
			client.Jar = nil
			body := &recoveryStepUpTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
			var native *http.Response
			client.Transport = recoveryStepUpTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				_ = r.Body.Close()
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].Value != cookie.Value {
					t.Error("step-up selected foreign current/companion cookies")
				}
				native = &http.Response{StatusCode: status, Header: http.Header{
					"Location": {input.Origin + "/other"}, "Cache-Control": {"no-store"}, "Retry-After": {"7"},
					"X-Csrf-Token": {"synthetic-native-proof"},
					"Set-Cookie":   {"__Host-identity=synthetic-native-successor; Path=/; HttpOnly; Secure; SameSite=Lax", "__Host-identity_csrf=synthetic-native-csrf; Path=/; Secure; SameSite=Lax"},
				}, Body: body, Request: r}
				return native, nil
			})
			wire, err := mfaRecoveryStepUpBody(input)
			if err != nil {
				t.Fatal("valid selected step-up intent rejected")
			}
			response, err := sendMFARecoveryStepUp(t, ctx, client, origin, input.CSRF, cookie, wire)
			if err != nil || response != native || body.reads != 0 || body.closes != 0 || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || len(response.Cookies()) != 2 {
				t.Fatal("step-up consumed or interpreted the native response")
			}
			_ = response.Body.Close()
			if calls != 1 || redirects != 0 || foreign.reads != 0 || foreign.writes != 0 || input.Client.Jar != foreign || input.Client.Transport != originalTransport || input.Client.Timeout != time.Second || client.Timeout != time.Second || !reflect.DeepEqual(jar.Cookies(origin), before) {
				t.Fatal("step-up followed redirect, retried or changed caller client/jar")
			}
			current, err := originalRefreshCookie(input.Session, origin)
			if err != nil || !reflect.DeepEqual(current, cookie) || input.CSRF != cookieRefreshTestProof {
				t.Fatal("step-up adopted response session or CSRF custody")
			}
		})
	}
}

func TestIdentitytestMFARecoveryStepUpRejectsMalformedInputsBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*MFARecoveryStepUpRequest)
	}{
		{"no command", func(r *MFARecoveryStepUpRequest) { r.CommandID = "" }},
		{"zero command", func(r *MFARecoveryStepUpRequest) { r.CommandID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical command", func(r *MFARecoveryStepUpRequest) { r.CommandID = "AQEBAQEBAQEBAQEBAQEBAR" }},
		{"no factor", func(r *MFARecoveryStepUpRequest) { r.FactorID = "" }},
		{"zero factor", func(r *MFARecoveryStepUpRequest) { r.FactorID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical factor", func(r *MFARecoveryStepUpRequest) { r.FactorID = "AgICAgICAgICAgICAgICAgJ" }},
		{"same command and factor", func(r *MFARecoveryStepUpRequest) { r.FactorID = r.CommandID }},
		{"no code", func(r *MFARecoveryStepUpRequest) { r.Code = "" }},
		{"five digits", func(r *MFARecoveryStepUpRequest) { r.Code = "12345" }},
		{"seven digits", func(r *MFARecoveryStepUpRequest) { r.Code = "1234567" }},
		{"nine digits", func(r *MFARecoveryStepUpRequest) { r.Code = "123456789" }},
		{"oversized code", func(r *MFARecoveryStepUpRequest) { r.Code = strings.Repeat("1", 129) }},
		{"leading space", func(r *MFARecoveryStepUpRequest) { r.Code = " 12345" }},
		{"trailing space", func(r *MFARecoveryStepUpRequest) { r.Code = "12345 " }},
		{"alphabetic code", func(r *MFARecoveryStepUpRequest) { r.Code = "12345a" }},
		{"Unicode digits", func(r *MFARecoveryStepUpRequest) { r.Code = "１２３４５６" }},
		{"control code", func(r *MFARecoveryStepUpRequest) { r.Code = "12345\n" }},
		{"no CSRF", func(r *MFARecoveryStepUpRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *MFARecoveryStepUpRequest) { r.CSRF = "synthetic-private-csrf" }},
		{"no client", func(r *MFARecoveryStepUpRequest) { r.Client = nil }},
		{"no transport", func(r *MFARecoveryStepUpRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *MFARecoveryStepUpRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *MFARecoveryStepUpRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{"proxy", func(r *MFARecoveryStepUpRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *MFARecoveryStepUpRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *MFARecoveryStepUpRequest) { r.Origin += "/" }},
		{"origin query", func(r *MFARecoveryStepUpRequest) { r.Origin += "?purpose=foreign" }},
		{"different fixture origin", func(r *MFARecoveryStepUpRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"no fixture", func(r *MFARecoveryStepUpRequest) { r.Session = SessionFixture{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := recoveryStepUpTestRequest(t)
			test.change(&input)
			response, err := IdentitytestMFARecoveryStepUp(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "private.invalid") {
				t.Fatal("malformed step-up input reached IO or disclosed custody")
			}
		})
	}
}

func TestIdentitytestMFARecoveryStepUpRequiresOwnerContextAndLiveFixture(t *testing.T) {
	input := recoveryStepUpTestRequest(t)
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestMFARecoveryStepUp(owner, t.Context(), input)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("step-up accepted absent test ownership")
		}
	}
	response, err := IdentitytestMFARecoveryStepUp(t, nil, input)
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("step-up accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestMFARecoveryStepUp(t, ctx, input); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("step-up lost original cancellation")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if response, err := IdentitytestMFARecoveryStepUp(t, ctx, input); response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("step-up lost original expired deadline")
	}
	for _, closed := range []bool{false, true} {
		input := recoveryStepUpTestRequest(t)
		if closed {
			input.Session.state.close()
		} else {
			input.Session.state.mu.Lock()
			input.Session.state.cookie.MaxAge = 60
			input.Session.state.cookie.Expires = time.Now().Add(-time.Minute)
			input.Session.state.mu.Unlock()
		}
		response, err := IdentitytestMFARecoveryStepUp(t, t.Context(), input)
		var conflict identity.ConflictError
		if response != nil || !errors.As(err, &conflict) {
			t.Fatal("step-up reused closed or expired original fixture")
		}
	}
}

func TestIdentitytestMFARecoveryStepUpCleanupAndDeadline(t *testing.T) {
	var response *http.Response
	body := &recoveryStepUpTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
	t.Run("bounded unread response", func(t *testing.T) {
		input := recoveryStepUpTestRequest(t)
		origin, _ := url.Parse(input.Origin)
		cookie, err := originalRefreshCookie(input.Session, origin)
		if err != nil {
			t.Fatal("could not select original fixture cookie")
		}
		parent, stop := context.WithTimeout(context.Background(), time.Second)
		t.Cleanup(stop)
		ctx, _, client := newLoginClient(t, parent, input.Client, input.Client.Transport.(*http.Transport))
		client.Jar = nil
		client.Transport = recoveryStepUpTestTransport(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: body, Request: r}, nil
		})
		wire, err := mfaRecoveryStepUpBody(input)
		if err != nil {
			t.Fatal("valid selected step-up intent rejected")
		}
		response, err = sendMFARecoveryStepUp(t, ctx, client, origin, input.CSRF, cookie, wire)
		if err != nil || response == nil || response.Request.Context().Err() != nil || body.reads != 0 || body.closes != 0 {
			t.Fatal("step-up ended or consumed native response before handoff")
		}
		want, _ := parent.Deadline()
		got, bounded := response.Request.Context().Deadline()
		if !bounded || !got.Equal(want) {
			t.Fatal("step-up extended original response deadline")
		}
	})
	if response == nil || response.Request.Context().Err() == nil || body.reads != 0 || body.closes != 1 {
		t.Fatal("step-up cleanup did not close unread response and cancel IO")
	}
}

func TestIdentitytestMFARecoveryStepUpSanitizesUncertainIOWithoutRetry(t *testing.T) {
	input := recoveryStepUpTestRequest(t)
	origin, _ := url.Parse(input.Origin)
	cookie, err := originalRefreshCookie(input.Session, origin)
	if err != nil {
		t.Fatal("could not select original fixture cookie")
	}
	var calls int
	client := &http.Client{Transport: recoveryStepUpTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		_ = r.Body.Close()
		return nil, errors.New("synthetic-private-transport-detail")
	})}
	wire, err := mfaRecoveryStepUpBody(input)
	if err != nil {
		t.Fatal("valid selected step-up intent rejected")
	}
	response, err := sendMFARecoveryStepUp(t, t.Context(), client, origin, input.CSRF, cookie, wire)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), input.Code) || calls != 1 {
		t.Fatal("uncertain step-up IO was accepted, replayed or disclosed")
	}
}

func TestIdentitytestMFARecoveryStepUpRequestRedactsCustody(t *testing.T) {
	input := recoveryStepUpTestRequest(t)
	input.Origin, input.CSRF, input.CommandID, input.FactorID, input.Code = "synthetic-private-origin", "synthetic-private-csrf", "synthetic-private-command", "synthetic-private-factor", "synthetic-private-code"
	for _, value := range []any{input, &input} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") {
				t.Fatal("step-up formatting disclosed borrowed custody or code")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("step-up JSON export disclosed borrowed custody or code")
		}
	}
	if data, err := input.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("step-up text export disclosed borrowed custody or code")
	}
}

func recoveryStepUpTestRequest(t testing.TB) MFARecoveryStepUpRequest {
	t.Helper()
	// This committed original-response fixture tests inert transport custody;
	// no code computation, proof issuance or genuine authentication is simulated.
	base := cookieRefreshTestRequest(t, "https://127.0.0.1:8443", false)
	return MFARecoveryStepUpRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF,
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", FactorID: "AgICAgICAgICAgICAgICAg", Code: "000123"}
}

type recoveryStepUpTestTransport func(*http.Request) (*http.Response, error)

func (f recoveryStepUpTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type recoveryStepUpTestBody struct {
	io.Reader
	reads, closes int
}

func (b *recoveryStepUpTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *recoveryStepUpTestBody) Close() error               { b.closes++; return nil }

type recoveryStepUpTestJar struct {
	jar           http.CookieJar
	reads, writes int
}

func (j *recoveryStepUpTestJar) Cookies(u *url.URL) []*http.Cookie {
	j.reads++
	return j.jar.Cookies(u)
}

func (j *recoveryStepUpTestJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.writes++
	j.jar.SetCookies(u, cookies)
}
