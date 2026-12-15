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

func TestIdentitytestPhoneChangePreservesOriginalIntentAndNativeResponse(t *testing.T) {
	for _, send := range []bool{true, false} {
		for _, status := range []int{200, 202, 400, 403, 409, 421, 429, 503, 302, 307, 308} {
			t.Run(fmt.Sprintf("send=%t/status=%d", send, status), func(t *testing.T) {
				var calls atomic.Int32
				var redirects int
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					wire, err := io.ReadAll(r.Body)
					var fields map[string]string
					if err != nil || json.Unmarshal(wire, &fields) != nil {
						t.Error("phone change did not send a closed string-valued native body")
					}
					want := map[string]string{"flowID": "original-session-flow", "sendCommandID": "AgICAgICAgICAgICAgICAg", "code": "000123", "proofID": "AwMDAwMDAwMDAwMDAwMDAw", "reason": "user-requested"}
					path, key, cookies := "/v1/phone/update", "original-phone-update", 1
					if send {
						want = map[string]string{"flowID": "original-session-flow", "number": "+12025550125", "previousNumber": "+12025550123", "identifierID": "original-phone", "expectedIdentifierVersion": "9007199254740993", "expectedVerificationVersion": "18446744073709551614", "proofID": "AQEBAQEBAQEBAQEBAQEBAQ"}
						path, key, cookies = "/v1/phone/send-verification", "original-phone-change-send", 2
						device, err := r.Cookie("__Host-identity_device")
						if err != nil || device.Value != strings.Repeat("A", 114) {
							t.Error("phone change send replaced original device custody")
						}
					}
					if !reflect.DeepEqual(fields, want) || r.Method != http.MethodPost || r.URL.RequestURI() != path || len(r.Cookies()) != cookies || r.Header.Get("Idempotency-Key") != key {
						t.Error("phone change changed selected route, original intent, version precision or key")
					}
					cookie, err := r.Cookie("__Host-identity")
					if err != nil || cookie.Value != cookieRefreshTestOriginal || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != cookieRefreshTestProof || r.Header.Get("Content-Type") != "application/json" {
						t.Error("phone change replaced original session, origin or stored synchronizer")
					}
					for _, header := range []string{"Origin", "X-CSRF-Token", "Content-Type", "Idempotency-Key"} {
						if len(r.Header.Values(header)) != 1 {
							t.Error("phone change duplicated a native header")
						}
					}
					for _, header := range []string{"Authorization", "X-API-Key", "X-Tenant-ID", "X-Actor-ID", "X-MFA-Variant"} {
						if len(r.Header.Values(header)) != 0 {
							t.Error("phone change introduced alternate authority")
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
				sendReq, updateReq := phoneChangeTestRequests(t, server.URL)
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
					response, err = IdentitytestPhoneChangeSend(t, t.Context(), sendReq)
				} else {
					response, err = IdentitytestPhoneChangeUpdate(t, t.Context(), updateReq)
				}
				if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-unselected-response" || len(response.Cookies()) != 1 || response.Request.Context().Err() != nil {
					t.Fatal("phone change interpreted or replaced native HTTP response custody")
				}
				wire, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(wire) != `{"native":"unparsed","commitOutcome":"unknown"}` || calls.Load() != 1 || redirects != 0 {
					t.Fatal("phone change read the response, retried or followed a redirect")
				}
				if observed.reads != 0 || observed.writes != 0 || client.Jar != observed || client.Transport != originalTransport || client.Timeout != time.Second || !reflect.DeepEqual(*sendReq.Device, originalDevice) {
					t.Fatal("phone change mutated client configuration, ambient custody or original device")
				}
				cookie, err := originalRefreshCookie(sendReq.Session, origin)
				if err != nil || cookie.Value != cookieRefreshTestOriginal || sendReq.CSRF != cookieRefreshTestProof {
					t.Fatal("phone change adopted replacement session or synchronizer")
				}
			})
		}
	}
}

func TestIdentitytestPhoneChangeRejectsMalformedSendBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*PhoneChangeSendRequest)
	}{
		{"no flow", func(r *PhoneChangeSendRequest) { r.FlowID = "" }},
		{"long flow", func(r *PhoneChangeSendRequest) { r.FlowID = strings.Repeat("f", 129) }},
		{"non-ASCII flow", func(r *PhoneChangeSendRequest) { r.FlowID = "original-ä" }},
		{"space flow", func(r *PhoneChangeSendRequest) { r.FlowID = "original flow" }},
		{"no proof", func(r *PhoneChangeSendRequest) { r.ProofID = "" }},
		{"zero proof", func(r *PhoneChangeSendRequest) { r.ProofID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"no identifier", func(r *PhoneChangeSendRequest) { r.IdentifierID = "" }},
		{"invalid identifier", func(r *PhoneChangeSendRequest) { r.IdentifierID = "original phone" }},
		{"zero identifier version", func(r *PhoneChangeSendRequest) { r.ExpectedIdentifierVersion = 0 }},
		{"overflow identifier version", func(r *PhoneChangeSendRequest) { r.ExpectedIdentifierVersion = ^uint64(0) }},
		{"zero verification version", func(r *PhoneChangeSendRequest) { r.ExpectedVerificationVersion = 0 }},
		{"overflow verification version", func(r *PhoneChangeSendRequest) { r.ExpectedVerificationVersion = ^uint64(0) }},
		{"same number", func(r *PhoneChangeSendRequest) { r.Number = r.PreviousNumber }},
		{"no next number", func(r *PhoneChangeSendRequest) { r.Number = "" }},
		{"no predecessor number", func(r *PhoneChangeSendRequest) { r.PreviousNumber = "" }},
		{"formatted number", func(r *PhoneChangeSendRequest) { r.Number = "+1 2025550125" }},
		{"Unicode predecessor", func(r *PhoneChangeSendRequest) { r.PreviousNumber = "+１２３" }},
		{"zero country prefix", func(r *PhoneChangeSendRequest) { r.Number = "+02025550125" }},
		{"oversized international number", func(r *PhoneChangeSendRequest) { r.Number = "+1234567890123456" }},
		{"oversized national number", func(r *PhoneChangeSendRequest) { r.Number = strings.Repeat("1", 129) }},
		{"no key", func(r *PhoneChangeSendRequest) { r.RequestKey = "" }},
		{"bad key", func(r *PhoneChangeSendRequest) { r.RequestKey = "private key" }},
		{"no device", func(r *PhoneChangeSendRequest) { r.Device = nil }},
		{"expired device", func(r *PhoneChangeSendRequest) { r.Device.Expires = time.Now().Add(-time.Hour) }},
		{"no CSRF", func(r *PhoneChangeSendRequest) { r.CSRF = "" }},
		{"no session", func(r *PhoneChangeSendRequest) { r.Session = SessionFixture{} }},
		{"plaintext origin", func(r *PhoneChangeSendRequest) { r.Origin = "http://127.0.0.1:8443" }},
		{"unverified TLS", func(r *PhoneChangeSendRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, _ := phoneChangeTestRequests(t, "https://127.0.0.1:8443")
			test.change(&req)
			response, err := IdentitytestPhoneChangeSend(t, t.Context(), req)
			var invalid identity.InvalidInputError
			var conflict identity.ConflictError
			if response != nil || !errors.As(err, &invalid) && !errors.As(err, &conflict) {
				t.Fatal("malformed phone change send escaped local validation")
			}
		})
	}
}

func TestIdentitytestPhoneChangeRejectsMalformedUpdateBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*PhoneChangeUpdateRequest)
	}{
		{"no flow", func(r *PhoneChangeUpdateRequest) { r.FlowID = "" }},
		{"non-ASCII flow", func(r *PhoneChangeUpdateRequest) { r.FlowID = "original-ä" }},
		{"no send command", func(r *PhoneChangeUpdateRequest) { r.SendCommandID = "" }},
		{"noncanonical command", func(r *PhoneChangeUpdateRequest) { r.SendCommandID = "AgICAgICAgICAgICAgICA" }},
		{"no code", func(r *PhoneChangeUpdateRequest) { r.Code = "" }},
		{"short code", func(r *PhoneChangeUpdateRequest) { r.Code = "123" }},
		{"long code", func(r *PhoneChangeUpdateRequest) { r.Code = strings.Repeat("1", 129) }},
		{"Unicode code", func(r *PhoneChangeUpdateRequest) { r.Code = "１２３４５６" }},
		{"spaced code", func(r *PhoneChangeUpdateRequest) { r.Code = "000 123" }},
		{"no proof", func(r *PhoneChangeUpdateRequest) { r.ProofID = "" }},
		{"zero proof", func(r *PhoneChangeUpdateRequest) { r.ProofID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"no reason", func(r *PhoneChangeUpdateRequest) { r.Reason = "" }},
		{"long reason", func(r *PhoneChangeUpdateRequest) { r.Reason = strings.Repeat("a", 65) }},
		{"unregistered-shaped reason", func(r *PhoneChangeUpdateRequest) { r.Reason = "user requested" }},
		{"uppercase reason", func(r *PhoneChangeUpdateRequest) { r.Reason = "User-requested" }},
		{"no key", func(r *PhoneChangeUpdateRequest) { r.RequestKey = "" }},
		{"long key", func(r *PhoneChangeUpdateRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"no CSRF", func(r *PhoneChangeUpdateRequest) { r.CSRF = "" }},
		{"no session", func(r *PhoneChangeUpdateRequest) { r.Session = SessionFixture{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, req := phoneChangeTestRequests(t, "https://127.0.0.1:8443")
			test.change(&req)
			response, err := IdentitytestPhoneChangeUpdate(t, t.Context(), req)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("malformed phone update escaped local validation")
			}
		})
	}
}

func TestIdentitytestPhoneChangePreservesBoundedNativeBodyShape(t *testing.T) {
	sendReq, updateReq := phoneChangeTestRequests(t, "https://127.0.0.1:8443")
	sendReq.Number, sendReq.PreviousNumber = "02025550125", "02025550123"
	wire, err := phoneChangeSendBody(sendReq)
	var fields map[string]string
	if err != nil || json.Unmarshal(wire, &fields) != nil || fields["number"] != sendReq.Number || fields["previousNumber"] != sendReq.PreviousNumber {
		t.Fatal("phone change normalized national numbers instead of preserving configured native intent")
	}
	updateReq.Code, updateReq.Reason = "a!0Z", "user.requested_1"
	wire, err = phoneChangeUpdateBody(updateReq)
	if err != nil || json.Unmarshal(wire, &fields) != nil || fields["code"] != updateReq.Code || fields["reason"] != updateReq.Reason {
		t.Fatal("phone update imposed a six-digit code or changed registered reason shape")
	}
}

func TestIdentitytestPhoneChangeRequestsRedactCustodyAndHonorContext(t *testing.T) {
	sendReq, updateReq := phoneChangeTestRequests(t, "https://127.0.0.1:8443")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestPhoneChangeSend(t, ctx, sendReq); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("phone change send ignored cancellation")
	}
	if response, err := IdentitytestPhoneChangeUpdate(t, ctx, updateReq); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("phone update ignored cancellation")
	}
	if response, err := IdentitytestPhoneChangeSend(nil, t.Context(), sendReq); response != nil || err == nil {
		t.Fatal("phone change accepted missing test owner")
	}
	if response, err := IdentitytestPhoneChangeUpdate(t, nil, updateReq); response != nil || err == nil {
		t.Fatal("phone update accepted missing context")
	}
	sendReq.Origin, sendReq.Number, sendReq.PreviousNumber, sendReq.IdentifierID, sendReq.ProofID, sendReq.CSRF, sendReq.RequestKey, sendReq.FlowID = "synthetic-private-origin", "synthetic-private-number", "synthetic-private-previous", "synthetic-private-identifier", "synthetic-private-proof", "synthetic-private-csrf", "synthetic-private-key", "synthetic-private-flow"
	sendReq.Device.Value = "synthetic-private-device"
	updateReq.Origin, updateReq.Code, updateReq.CSRF, updateReq.FlowID, updateReq.ProofID, updateReq.RequestKey, updateReq.Reason = "synthetic-private-origin", "synthetic-private-code", "synthetic-private-csrf", "synthetic-private-flow", "synthetic-private-proof", "synthetic-private-key", "synthetic-private-reason"
	updateReq.SendCommandID = "synthetic-private-send"
	for _, value := range []any{sendReq, &sendReq, updateReq, &updateReq} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") || strings.Contains(fmt.Sprintf(format, value), cookieRefreshTestOriginal) {
				t.Fatal("phone change formatting disclosed private intent or custody")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("phone change JSON export disclosed private intent or custody")
		}
	}
	for _, value := range []interface{ MarshalText() ([]byte, error) }{sendReq, updateReq} {
		if data, err := value.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("phone change text export disclosed private intent or custody")
		}
	}
}

func phoneChangeTestRequests(t testing.TB, origin string) (PhoneChangeSendRequest, PhoneChangeUpdateRequest) {
	t.Helper()
	// This shares inert transport custody, not native proof or SMS success.
	base, _ := phoneVerificationTestRequests(t, origin)
	return PhoneChangeSendRequest{Client: base.Client, Origin: origin, Session: base.Session, Device: base.Device, CSRF: base.CSRF,
			RequestKey: "original-phone-change-send", FlowID: base.FlowID, Number: "+12025550125", PreviousNumber: "+12025550123", IdentifierID: "original-phone",
			ExpectedIdentifierVersion: 9007199254740993, ExpectedVerificationVersion: ^uint64(0) - 1, ProofID: base.ProofID},
		PhoneChangeUpdateRequest{Client: base.Client, Origin: origin, Session: base.Session, CSRF: base.CSRF, RequestKey: "original-phone-update",
			FlowID: base.FlowID, SendCommandID: "AgICAgICAgICAgICAgICAg", Code: "000123", ProofID: "AwMDAwMDAwMDAwMDAwMDAw", Reason: "user-requested"}
}
