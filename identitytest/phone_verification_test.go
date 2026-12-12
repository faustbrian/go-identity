package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestPhoneVerificationSendsExactNativeIntentWithoutAmbientCustody(t *testing.T) {
	for _, send := range []bool{true, false} {
		for _, status := range []int{200, 202, 400, 403, 409, 421, 429, 503, 302, 307, 308} {
			t.Run(fmt.Sprintf("send=%t/status=%d", send, status), func(t *testing.T) {
				var calls atomic.Int32
				var redirects int
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					wire, err := io.ReadAll(r.Body)
					var fields map[string]string
					if err != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 3 || fields["flowID"] != "original-session-flow" {
						t.Error("phone operation changed the explicit original flow or closed JSON body")
					}
					path, cookieCount, key := "/v1/phone/verify", 1, ""
					if send {
						path, cookieCount, key = "/v1/phone/send-verification", 2, "original-phone-send"
						if fields["number"] != "+12025550123" || fields["proofID"] != "AQEBAQEBAQEBAQEBAQEBAQ" {
							t.Error("send changed caller phone/proof intent")
						}
						device, err := r.Cookie("__Host-identity_device")
						if err != nil || device.Value != strings.Repeat("A", 114) {
							t.Error("send replaced borrowed native-shaped device custody")
						}
					} else if fields["sendCommandID"] != "AgICAgICAgICAgICAgICAg" || fields["code"] != "000123" {
						t.Error("verification replaced caller challenge/code or lost leading zeros")
					}
					if r.Method != http.MethodPost || r.URL.RequestURI() != path || len(r.Cookies()) != cookieCount || r.Header.Get("Idempotency-Key") != key {
						t.Error("phone operation changed route, credential profile or keyed-send selection")
					}
					cookie, err := r.Cookie("__Host-identity")
					if err != nil || cookie.Value != cookieRefreshTestOriginal || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != cookieRefreshTestProof || r.Header.Get("Content-Type") != "application/json" {
						t.Error("phone operation changed original ordinary session, Origin, CSRF or content type")
					}
					for _, header := range []string{"Origin", "X-CSRF-Token", "Content-Type"} {
						if len(r.Header.Values(header)) != 1 {
							t.Error("phone operation duplicated a native header")
						}
					}
					for _, header := range []string{"Authorization", "X-API-Key", "X-Tenant-ID", "X-Actor-ID", "X-MFA-Variant"} {
						if len(r.Header.Values(header)) != 0 {
							t.Error("phone operation introduced alternate authority or operation selection")
						}
					}
					w.Header().Set("Location", "https://"+r.Host+"/unselected")
					w.Header().Set("Retry-After", "7")
					w.Header().Set("X-CSRF-Token", "synthetic-unselected-response")
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-unselected", Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteLaxMode})
					w.WriteHeader(status)
					_, _ = io.WriteString(w, `{"native":"unparsed","commitOutcome":"unknown"}`)
				}))
				t.Cleanup(server.Close)
				sendReq, verifyReq := phoneVerificationTestRequests(t, server.URL)
				client := sendReq.Client
				client.Transport = &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
				client.Timeout = time.Second
				client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
				jar, _ := cookiejar.New(nil)
				origin, _ := url.Parse(server.URL)
				jar.SetCookies(origin, []*http.Cookie{{Name: "ambient", Value: "synthetic-do-not-send", Secure: true, Path: "/"}})
				observed := &phoneVerificationTestJar{jar: jar}
				client.Jar = observed
				originalTransport, originalDevice := client.Transport, *sendReq.Device
				var response *http.Response
				var err error
				if send {
					response, err = IdentitytestPhoneVerificationSend(t, t.Context(), sendReq)
				} else {
					response, err = IdentitytestPhoneVerification(t, t.Context(), verifyReq)
				}
				if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-unselected-response" || len(response.Cookies()) != 1 || response.Request.Context().Err() != nil {
					t.Fatal("phone operation consumed or interpreted the native response")
				}
				wire, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(wire) != `{"native":"unparsed","commitOutcome":"unknown"}` || calls.Load() != 1 || redirects != 0 {
					t.Fatal("phone operation read the response, retried or followed a redirect")
				}
				if observed.reads != 0 || observed.writes != 0 || client.Jar != observed || client.Transport != originalTransport || client.Timeout != time.Second || !reflect.DeepEqual(*sendReq.Device, originalDevice) {
					t.Fatal("phone operation touched ambient custody, client configuration or borrowed device")
				}
				cookie, err := originalRefreshCookie(sendReq.Session, origin)
				if err != nil || cookie.Value != cookieRefreshTestOriginal || sendReq.CSRF != cookieRefreshTestProof {
					t.Fatal("phone response replaced original session or synchronizer custody")
				}
			})
		}
	}
}

func TestIdentitytestPhoneVerificationReturnsExactUnreadResponseAndSanitizesUncertainIO(t *testing.T) {
	for _, send := range []bool{true, false} {
		for _, uncertain := range []bool{false, true} {
			t.Run(fmt.Sprintf("send=%t/uncertain=%t", send, uncertain), func(t *testing.T) {
				sendReq, verifyReq := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
				origin, _ := url.Parse(sendReq.Origin)
				cookie, _ := originalRefreshCookie(sendReq.Session, origin)
				path, key, device := "/v1/phone/verify", "", (*http.Cookie)(nil)
				wire, err := phoneVerificationBody(verifyReq)
				if send {
					path, key, device = "/v1/phone/send-verification", sendReq.RequestKey, sendReq.Device
					wire, err = phoneVerificationSendBody(sendReq)
				}
				if err != nil {
					t.Fatal("valid phone intent rejected")
				}
				var calls int
				body := &phoneVerificationTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
				native := &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"7"}}, Body: body}
				client := &http.Client{Transport: phoneVerificationTestTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.GetBody != nil || r.ContentLength != int64(len(wire)) || len(r.Trailer) != 0 {
						t.Error("phone operation made the sensitive POST replayable")
					}
					_ = r.Body.Close()
					if uncertain {
						return nil, errors.New("synthetic-private-transport-detail")
					}
					native.Request = r
					return native, nil
				})}
				response, err := sendPhoneVerification(t, t.Context(), client, origin, sendReq.CSRF, path, key, cookie, device, wire)
				if calls != 1 {
					t.Fatal("phone operation retried uncertain IO")
				}
				if uncertain {
					var unavailable identity.UnavailableError
					if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") {
						t.Fatal("phone uncertain IO was accepted or disclosed")
					}
					return
				}
				if err != nil || response != native || body.reads != 0 || body.closes != 0 {
					t.Fatal("phone helper replaced, consumed or closed the original native response")
				}
				_ = response.Body.Close()
			})
		}
	}
}

func TestIdentitytestPhoneVerificationRejectsMalformedSendBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*PhoneVerificationSendRequest)
	}{
		{"missing flow", func(r *PhoneVerificationSendRequest) { r.FlowID = "" }},
		{"oversized flow", func(r *PhoneVerificationSendRequest) { r.FlowID = strings.Repeat("f", 129) }},
		{"whitespace flow", func(r *PhoneVerificationSendRequest) { r.FlowID = "original flow" }},
		{"control flow", func(r *PhoneVerificationSendRequest) { r.FlowID = "original\x00flow" }},
		{"invalid UTF8 flow", func(r *PhoneVerificationSendRequest) { r.FlowID = "original\xff" }},
		{"no proof", func(r *PhoneVerificationSendRequest) { r.ProofID = "" }},
		{"zero proof", func(r *PhoneVerificationSendRequest) { r.ProofID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical proof", func(r *PhoneVerificationSendRequest) { r.ProofID = "AQEBAQEBAQEBAQEBAQEBAR" }},
		{"no number", func(r *PhoneVerificationSendRequest) { r.Number = "" }},
		{"national number", func(r *PhoneVerificationSendRequest) { r.Number = "2025550123" }},
		{"leading whitespace number", func(r *PhoneVerificationSendRequest) { r.Number = " +12025550123" }},
		{"number extension", func(r *PhoneVerificationSendRequest) { r.Number = "+12025550123x2" }},
		{"Unicode number", func(r *PhoneVerificationSendRequest) { r.Number = "+１２０２５５５０１２３" }},
		{"zero country prefix", func(r *PhoneVerificationSendRequest) { r.Number = "+02025550123" }},
		{"oversized number", func(r *PhoneVerificationSendRequest) { r.Number = "+1234567890123456" }},
		{"no key", func(r *PhoneVerificationSendRequest) { r.RequestKey = "" }},
		{"invalid key", func(r *PhoneVerificationSendRequest) { r.RequestKey = "private key" }},
		{"oversized key", func(r *PhoneVerificationSendRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"no device", func(r *PhoneVerificationSendRequest) { r.Device = nil }},
		{"wrong device name", func(r *PhoneVerificationSendRequest) { r.Device.Name = "__Host-other" }},
		{"device domain", func(r *PhoneVerificationSendRequest) { r.Device.Domain = "127.0.0.1" }},
		{"device path", func(r *PhoneVerificationSendRequest) { r.Device.Path = "/other" }},
		{"insecure device", func(r *PhoneVerificationSendRequest) { r.Device.Secure = false }},
		{"script-readable device", func(r *PhoneVerificationSendRequest) { r.Device.HttpOnly = false }},
		{"cross-site device", func(r *PhoneVerificationSendRequest) { r.Device.SameSite = http.SameSiteNoneMode }},
		{"partitioned device", func(r *PhoneVerificationSendRequest) { r.Device.Partitioned = true }},
		{"quoted device", func(r *PhoneVerificationSendRequest) { r.Device.Quoted = true }},
		{"unparsed device", func(r *PhoneVerificationSendRequest) { r.Device.Unparsed = []string{"unknown"} }},
		{"browser-only device", func(r *PhoneVerificationSendRequest) { r.Device.MaxAge = 0 }},
		{"deletion device", func(r *PhoneVerificationSendRequest) { r.Device.MaxAge = -1 }},
		{"short device lifetime", func(r *PhoneVerificationSendRequest) { r.Device.MaxAge = 3599 }},
		{"long device lifetime", func(r *PhoneVerificationSendRequest) { r.Device.MaxAge = 7*24*3600 + 1 }},
		{"no device expiry", func(r *PhoneVerificationSendRequest) { r.Device.Expires = time.Time{} }},
		{"short device token", func(r *PhoneVerificationSendRequest) { r.Device.Value = strings.Repeat("A", 113) }},
		{"padded device token", func(r *PhoneVerificationSendRequest) { r.Device.Value = strings.Repeat("A", 113) + "=" }},
		{"noncanonical device token", func(r *PhoneVerificationSendRequest) { r.Device.Value = strings.Repeat("A", 113) + "B" }},
		{"no CSRF", func(r *PhoneVerificationSendRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *PhoneVerificationSendRequest) { r.CSRF = "synthetic-private-csrf" }},
		{"no fixture", func(r *PhoneVerificationSendRequest) { r.Session = SessionFixture{} }},
		{"no client", func(r *PhoneVerificationSendRequest) { r.Client = nil }},
		{"unverified TLS", func(r *PhoneVerificationSendRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *PhoneVerificationSendRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *PhoneVerificationSendRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *PhoneVerificationSendRequest) { r.Origin = "https://private.invalid:443" }},
		{"fixture origin mismatch", func(r *PhoneVerificationSendRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"origin path", func(r *PhoneVerificationSendRequest) { r.Origin += "/" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, _ := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
			test.change(&req)
			response, err := IdentitytestPhoneVerificationSend(t, t.Context(), req)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "private.invalid") {
				t.Fatal("malformed send reached IO or disclosed private intent")
			}
		})
	}
}

func TestIdentitytestPhoneVerificationPreservesNativeCodeAndFlowBounds(t *testing.T) {
	_, req := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
	for _, code := range []string{"0001", "000123", "Ab!?", strings.Repeat("x", 128)} {
		req.Code, req.FlowID = code, "session-é"
		wire, err := phoneVerificationBody(req)
		var fields map[string]string
		if err != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 3 || fields["code"] != code || fields["flowID"] != req.FlowID {
			t.Fatal("verification narrowed or changed native code/flow bytes")
		}
	}
	for _, test := range []struct {
		name   string
		change func(*PhoneVerificationRequest)
	}{
		{"missing flow", func(r *PhoneVerificationRequest) { r.FlowID = "" }},
		{"oversized flow", func(r *PhoneVerificationRequest) { r.FlowID = strings.Repeat("f", 129) }},
		{"Unicode whitespace flow", func(r *PhoneVerificationRequest) { r.FlowID = "session\u00a0id" }},
		{"missing send", func(r *PhoneVerificationRequest) { r.SendCommandID = "" }},
		{"zero send", func(r *PhoneVerificationRequest) { r.SendCommandID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical send", func(r *PhoneVerificationRequest) { r.SendCommandID = "AgICAgICAgICAgICAgICAgJ" }},
		{"missing code", func(r *PhoneVerificationRequest) { r.Code = "" }},
		{"short code", func(r *PhoneVerificationRequest) { r.Code = "123" }},
		{"long code", func(r *PhoneVerificationRequest) { r.Code = strings.Repeat("x", 129) }},
		{"space code", func(r *PhoneVerificationRequest) { r.Code = "12 34" }},
		{"control code", func(r *PhoneVerificationRequest) { r.Code = "123\n" }},
		{"Unicode code", func(r *PhoneVerificationRequest) { r.Code = "１２３４" }},
		{"missing session", func(r *PhoneVerificationRequest) { r.Session = SessionFixture{} }},
		{"missing CSRF", func(r *PhoneVerificationRequest) { r.CSRF = "" }},
		{"missing client", func(r *PhoneVerificationRequest) { r.Client = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, req := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
			test.change(&req)
			response, err := IdentitytestPhoneVerification(t, t.Context(), req)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("malformed verification reached IO")
			}
		})
	}
}

func TestIdentitytestPhoneVerificationRequiresOwnershipAndLiveOriginalCustody(t *testing.T) {
	sendReq, verifyReq := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		_, sendErr := IdentitytestPhoneVerificationSend(owner, t.Context(), sendReq)
		_, verifyErr := IdentitytestPhoneVerification(owner, t.Context(), verifyReq)
		var invalid identity.InvalidInputError
		if !errors.As(sendErr, &invalid) || !errors.As(verifyErr, &invalid) {
			t.Fatal("phone helpers accepted absent test ownership")
		}
	}
	_, sendErr := IdentitytestPhoneVerificationSend(t, nil, sendReq)
	_, verifyErr := IdentitytestPhoneVerification(t, nil, verifyReq)
	var invalid identity.InvalidInputError
	if !errors.As(sendErr, &invalid) || !errors.As(verifyErr, &invalid) {
		t.Fatal("phone helpers accepted absent context ownership")
	}
	for _, expired := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		want := context.Canceled
		if expired {
			cancel()
			ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			want = context.DeadlineExceeded
		} else {
			cancel()
		}
		_, sendErr = IdentitytestPhoneVerificationSend(t, ctx, sendReq)
		_, verifyErr = IdentitytestPhoneVerification(t, ctx, verifyReq)
		cancel()
		if !errors.Is(sendErr, want) || !errors.Is(verifyErr, want) {
			t.Fatal("phone helpers lost original cancellation/deadline")
		}
	}
	sendReq.Device.Expires = time.Now().Add(-time.Minute)
	if response, err := IdentitytestPhoneVerificationSend(t, t.Context(), sendReq); response != nil || !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("phone send reused expired original device custody")
	}
	sendReq, verifyReq = phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
	sendReq.Session.state.close()
	_, sendErr = IdentitytestPhoneVerificationSend(t, t.Context(), sendReq)
	_, verifyErr = IdentitytestPhoneVerification(t, t.Context(), verifyReq)
	var conflict identity.ConflictError
	if !errors.As(sendErr, &conflict) || !errors.As(verifyErr, &conflict) {
		t.Fatal("phone helpers reused cleaned original session")
	}
	sendReq, verifyReq = phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
	sendReq.Session.state.mu.Lock()
	sendReq.Session.state.cookie.MaxAge = 60
	sendReq.Session.state.cookie.Expires = time.Now().Add(-time.Minute)
	sendReq.Session.state.mu.Unlock()
	_, sendErr = IdentitytestPhoneVerificationSend(t, t.Context(), sendReq)
	_, verifyErr = IdentitytestPhoneVerification(t, t.Context(), verifyReq)
	if !errors.As(sendErr, &conflict) || !errors.As(verifyErr, &conflict) {
		t.Fatal("phone helpers reused expired original session")
	}
}

func TestIdentitytestPhoneVerificationRejectsAlternativeSessionProfiles(t *testing.T) {
	for _, name := range []string{"__Host-identity-account-set", "__Host-identity-account-slot-1", "__Host-identity_impersonation", "__Host-identity_impersonation_csrf", "__Host-identity_device"} {
		t.Run(name, func(t *testing.T) {
			sendReq, verifyReq := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
			// Mutating this inert fixture's matching cookie/policy name selects an
			// alternate profile without manufacturing any native authentication.
			fixture := adminInventoryTestFixture(t, sendReq.Origin, name)
			fixture.state.mu.Lock()
			fixture.state.cookie.Value = cookieRefreshTestOriginal
			fixture.state.mu.Unlock()
			sendReq.Session, verifyReq.Session = fixture, fixture
			_, sendErr := IdentitytestPhoneVerificationSend(t, t.Context(), sendReq)
			_, verifyErr := IdentitytestPhoneVerification(t, t.Context(), verifyReq)
			var invalid identity.InvalidInputError
			if !errors.As(sendErr, &invalid) || !errors.As(verifyErr, &invalid) {
				t.Fatal("phone caller selected account-set, slot, impersonation or device as an ordinary session")
			}
		})
	}
}

func TestIdentitytestPhoneVerificationRetainsResponseDeadlineAndCleanup(t *testing.T) {
	var response *http.Response
	body := &phoneVerificationTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
	t.Run("bounded unread response", func(t *testing.T) {
		sendReq, _ := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
		parent, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		ctx, cancel, client := newLoginClient(t, parent, sendReq.Client, sendReq.Client.Transport.(*http.Transport))
		defer cancel()
		if limit, ok := ctx.Deadline(); !ok || time.Until(limit) <= 0 || time.Until(limit) > time.Second {
			t.Fatal("phone helper lost the earlier caller deadline")
		}
		client.Jar = nil
		client.Transport = phoneVerificationTestTransport(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			return &http.Response{StatusCode: 202, Header: make(http.Header), Body: body, Request: r}, nil
		})
		origin, _ := url.Parse(sendReq.Origin)
		cookie, _ := originalRefreshCookie(sendReq.Session, origin)
		wire, _ := phoneVerificationSendBody(sendReq)
		var err error
		response, err = sendPhoneVerification(t, ctx, client, origin, sendReq.CSRF, "/v1/phone/send-verification", sendReq.RequestKey, cookie, sendReq.Device, wire)
		if err != nil || response == nil || body.reads != 0 || body.closes != 0 || response.Request.Context().Err() != nil {
			t.Fatal("phone helper consumed or prematurely canceled response custody")
		}
	})
	if body.closes == 0 || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not close the native response and cancel remaining IO")
	}
}

func TestIdentitytestPhoneVerificationRequestsRedactCustody(t *testing.T) {
	sendReq, verifyReq := phoneVerificationTestRequests(t, "https://127.0.0.1:8443")
	sendReq.Origin, sendReq.Number, sendReq.ProofID, sendReq.CSRF, sendReq.RequestKey, sendReq.FlowID = "synthetic-private-origin", "synthetic-private-phone", "synthetic-private-proof", "synthetic-private-csrf", "synthetic-private-key", "synthetic-private-flow"
	sendReq.Device.Value = "synthetic-private-device"
	verifyReq.Origin, verifyReq.Code, verifyReq.CSRF, verifyReq.FlowID = "synthetic-private-origin", "synthetic-private-code", "synthetic-private-csrf", "synthetic-private-flow"
	verifyReq.SendCommandID = "synthetic-private-send"
	for _, value := range []any{sendReq, &sendReq, verifyReq, &verifyReq} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") || strings.Contains(fmt.Sprintf(format, value), cookieRefreshTestOriginal) {
				t.Fatal("phone request formatting disclosed private intent or custody")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("phone request JSON export disclosed private intent or custody")
		}
	}
	for _, value := range []interface{ MarshalText() ([]byte, error) }{sendReq, verifyReq} {
		if data, err := value.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("phone request text export disclosed private intent or custody")
		}
	}
}

func phoneVerificationTestRequests(t testing.TB, origin string) (PhoneVerificationSendRequest, PhoneVerificationRequest) {
	t.Helper()
	base := cookieRefreshTestRequest(t, origin, false)
	// This inert device-shaped cookie is not signed and proves only transport
	// custody. The primary-owned Reference test supplies genuine native custody.
	device := &http.Cookie{Name: "__Host-identity_device", Value: strings.Repeat("A", 114), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 3600, Expires: time.Now().Add(time.Hour)}
	return PhoneVerificationSendRequest{Client: base.Client, Origin: origin, Session: base.Session, Device: device, CSRF: base.CSRF,
			RequestKey: "original-phone-send", FlowID: "original-session-flow", Number: "+12025550123", ProofID: "AQEBAQEBAQEBAQEBAQEBAQ"},
		PhoneVerificationRequest{Client: base.Client, Origin: origin, Session: base.Session, CSRF: base.CSRF,
			FlowID: "original-session-flow", SendCommandID: "AgICAgICAgICAgICAgICAg", Code: "000123"}
}

type phoneVerificationTestTransport func(*http.Request) (*http.Response, error)

func (f phoneVerificationTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type phoneVerificationTestBody struct {
	io.Reader
	reads, closes int
}

func (b *phoneVerificationTestBody) Read(p []byte) (int, error) {
	b.reads++
	return b.Reader.Read(p)
}

func (b *phoneVerificationTestBody) Close() error { b.closes++; return nil }

type phoneVerificationTestJar struct {
	jar           http.CookieJar
	reads, writes int
}

func (j *phoneVerificationTestJar) Cookies(u *url.URL) []*http.Cookie {
	j.reads++
	return j.jar.Cookies(u)
}

func (j *phoneVerificationTestJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.writes++
	j.jar.SetCookies(u, cookies)
}
