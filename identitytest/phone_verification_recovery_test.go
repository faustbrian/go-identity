package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
)

func TestIdentitytestPhoneVerificationRecoveryPreservesOriginalCodeFreeCustody(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 429, 503, 307, 308} {
		t.Run(fmt.Sprintf("status=%d", status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				wire, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error("cannot read bounded recovery request")
				}
				assertPhoneVerificationRecoveryWire(t, wire)
				if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/phone/verify/recover" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != cookieRefreshTestProof {
					t.Error("recovery changed its selected route, Origin or current synchronizer")
				}
				cookie, cookieErr := r.Cookie("__Host-identity")
				if cookieErr != nil || len(r.Cookies()) != 1 || cookie.Value != cookieRefreshTestOriginal {
					t.Error("recovery changed original ordinary-session possession")
				}
				for _, header := range []string{"Authorization", "Idempotency-Key", "X-API-Key", "X-Tenant-ID", "X-Actor-ID"} {
					if len(r.Header.Values(header)) != 0 {
						t.Error("code-free history introduced another authority or a forbidden retry key")
					}
				}
				w.Header().Set("Location", "https://"+r.Host+"/unselected")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "unselected-response-csrf")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "unselected-response-cookie", Secure: true, HttpOnly: true, Path: "/"})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"commitOutcome":"unknown","verified":false}`)
			}))
			t.Cleanup(server.Close)
			req := phoneVerificationRecoveryTestRequest(t, server.URL)
			req.Client.Transport = &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
			var redirects int
			req.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			jar, _ := cookiejar.New(nil)
			origin, _ := url.Parse(server.URL)
			jar.SetCookies(origin, []*http.Cookie{{Name: "ambient", Value: "do-not-send", Secure: true, Path: "/"}})
			observed := &phoneVerificationTestJar{jar: jar}
			req.Client.Jar = observed
			originalTransport, originalRecovery := req.Client.Transport, req.Recovery
			response, err := IdentitytestPhoneVerificationRecovery(t, t.Context(), req)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "unselected-response-csrf" || len(response.Cookies()) != 1 {
				t.Fatal("recovery interpreted or replaced the original native response")
			}
			wire, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(wire) != `{"commitOutcome":"unknown","verified":false}` || calls.Load() != 1 || redirects != 0 {
				t.Fatal("recovery consumed the response, retried or followed a redirect")
			}
			if observed.reads != 0 || observed.writes != 0 || req.Client.Jar != observed || req.Client.Transport != originalTransport {
				t.Fatal("recovery used ambient browser custody or modified the borrowed client")
			}
			original, _ := originalRecovery.Bindings()
			after, _ := req.Recovery.Bindings()
			cookie, cookieErr := originalRefreshCookie(req.Session, origin)
			if original != after || cookieErr != nil || cookie.Value != cookieRefreshTestOriginal || req.CSRF != cookieRefreshTestProof {
				t.Fatal("recovery replaced original attempt, session or synchronizer custody")
			}
		})
	}
}

func TestIdentitytestPhoneVerificationRecoveryUsesExactUnreadNonReplayablePost(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprintf("uncertain=%t", uncertain), func(t *testing.T) {
			req := phoneVerificationRecoveryTestRequest(t, "https://127.0.0.1:8443")
			wire, err := phoneVerificationRecoveryBody(req)
			if err != nil {
				t.Fatal("valid original recovery cannot be encoded")
			}
			origin, _ := url.Parse(req.Origin)
			cookie, _ := originalRefreshCookie(req.Session, origin)
			var calls int
			body := &phoneVerificationTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
			native := &http.Response{StatusCode: 503, Header: make(http.Header), Body: body}
			client := &http.Client{Transport: phoneVerificationTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.GetBody != nil || r.URL.Path != "/v1/phone/verify/recover" || r.ContentLength != int64(len(wire)) || len(r.Trailer) != 0 {
					t.Error("recovery POST changed route or became replayable")
				}
				_ = r.Body.Close()
				if uncertain {
					return nil, errors.New("synthetic-private-transport-detail")
				}
				native.Request = r
				return native, nil
			})}
			response, err := sendPhoneVerification(t, t.Context(), client, origin, req.CSRF, "/v1/phone/verify/recover", "", cookie, nil, wire)
			if calls != 1 {
				t.Fatal("recovery repeated uncertain HTTP IO")
			}
			if uncertain {
				var unavailable identity.UnavailableError
				if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") {
					t.Fatal("uncertain recovery IO was accepted or disclosed")
				}
				return
			}
			if err != nil || response != native || body.reads != 0 || body.closes != 0 {
				t.Fatal("recovery consumed or replaced the original native response")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestPhoneVerificationRecoveryRejectsMalformedCustodyBeforeIO(t *testing.T) {
	for _, variant := range []struct {
		name string
		edit func(*PhoneVerificationRecoveryRequest)
	}{
		{"missing flow", func(r *PhoneVerificationRecoveryRequest) { r.FlowID = "" }},
		{"oversized flow", func(r *PhoneVerificationRecoveryRequest) { r.FlowID = strings.Repeat("f", 129) }},
		{"whitespace flow", func(r *PhoneVerificationRecoveryRequest) { r.FlowID = "original flow" }},
		{"invalid UTF8 flow", func(r *PhoneVerificationRecoveryRequest) { r.FlowID = "original\xff" }},
		{"missing recovery", func(r *PhoneVerificationRecoveryRequest) { r.Recovery = phone.VerificationRecovery{} }},
		{"missing synchronizer", func(r *PhoneVerificationRecoveryRequest) { r.CSRF = "" }},
		{"missing session", func(r *PhoneVerificationRecoveryRequest) { r.Session = SessionFixture{} }},
		{"missing client", func(r *PhoneVerificationRecoveryRequest) { r.Client = nil }},
		{"unverified TLS", func(r *PhoneVerificationRecoveryRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *PhoneVerificationRecoveryRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"origin path", func(r *PhoneVerificationRecoveryRequest) { r.Origin += "/" }},
		{"foreign origin", func(r *PhoneVerificationRecoveryRequest) { r.Origin = "https://private.invalid:443" }},
		{"alternate session profile", func(r *PhoneVerificationRecoveryRequest) {
			r.Session = adminInventoryTestFixture(t, r.Origin, "__Host-identity-account-set")
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			req := phoneVerificationRecoveryTestRequest(t, "https://127.0.0.1:8443")
			variant.edit(&req)
			response, err := IdentitytestPhoneVerificationRecovery(t, t.Context(), req)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private.invalid") {
				t.Fatal("malformed recovery reached IO or disclosed private input")
			}
		})
	}
}

func TestIdentitytestPhoneVerificationRecoveryRequiresOwnerContextAndLiveSession(t *testing.T) {
	req := phoneVerificationRecoveryTestRequest(t, "https://127.0.0.1:8443")
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		if response, err := IdentitytestPhoneVerificationRecovery(owner, t.Context(), req); response != nil || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("recovery accepted absent test ownership")
		}
	}
	if response, err := IdentitytestPhoneVerificationRecovery(t, nil, req); response != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("recovery accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestPhoneVerificationRecovery(t, ctx, req); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("recovery lost original cancellation")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if response, err := IdentitytestPhoneVerificationRecovery(t, ctx, req); response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("recovery lost the original expired deadline")
	}
	req.Session.state.close()
	if response, err := IdentitytestPhoneVerificationRecovery(t, t.Context(), req); response != nil || !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("recovery reused cleaned original session custody")
	}
}

func TestIdentitytestPhoneVerificationRecoveryRetainsResponseDeadlineAndCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"commitOutcome":"committed","verified":false}`)
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("bounded unread history", func(t *testing.T) {
		req := phoneVerificationRecoveryTestRequest(t, server.URL)
		req.Client.Transport = &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var err error
		response, err = IdentitytestPhoneVerificationRecovery(t, ctx, req)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("recovery canceled original response custody before the caller could read it")
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > time.Second {
			t.Fatal("recovery lost the earlier caller response deadline")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("recovery test cleanup did not cancel remaining response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("recovery test cleanup left the native response body open")
	}
}

func TestIdentitytestPhoneVerificationRecoveryRequestRedactsCustody(t *testing.T) {
	req := phoneVerificationRecoveryTestRequest(t, "https://127.0.0.1:8443")
	req.Origin, req.FlowID, req.CSRF = "synthetic-private-origin", "synthetic-private-flow", "synthetic-private-csrf"
	for _, value := range []any{req, &req} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			text := fmt.Sprintf(format, value)
			if strings.Contains(text, "synthetic-private") || strings.Contains(text, cookieRefreshTestOriginal) || strings.Contains(text, "AgICAgICAgICAgICAgICAg") {
				t.Fatal("recovery formatting disclosed session or original attempt custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("recovery request allowed implicit JSON disclosure")
		}
	}
	if wire, err := req.MarshalText(); err == nil || len(wire) != 0 || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("recovery request allowed implicit text disclosure")
	}
}

func phoneVerificationRecoveryTestRequest(t testing.TB, origin string) PhoneVerificationRecoveryRequest {
	t.Helper()
	_, base := phoneVerificationTestRequests(t, origin)
	recovery, err := phone.NewVerificationRecovery(otp.CheckRecoveryBindings{
		SendCommandID: "AgICAgICAgICAgICAgICAg",
		Attempt: otp.AttemptRecoveryIdentity{TenantID: "tenant-a", CommandID: "AwMDAwMDAwMDAwMDAwMDAw",
			AttemptID: "BAQEBAQEBAQEBAQEBAQEBA", Fingerprint: "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU", FingerprintKeyVersion: 19},
		ExpectedVersion: math.MaxUint64, DigestKeyVersion: 23, ScopeDigest: [32]byte{1, 2, 255},
	})
	if err != nil {
		t.Fatal("original bounded recovery correlation fixture is invalid")
	}
	return PhoneVerificationRecoveryRequest{Client: base.Client, Origin: origin, Session: base.Session, CSRF: base.CSRF,
		FlowID: base.FlowID, Recovery: recovery}
}

func assertPhoneVerificationRecoveryWire(t testing.TB, wire []byte) {
	t.Helper()
	var body map[string]json.RawMessage
	var flow string
	var recovery map[string]json.RawMessage
	var attempt map[string]json.RawMessage
	if json.Unmarshal(wire, &body) != nil || len(body) != 2 || json.Unmarshal(body["flowID"], &flow) != nil || flow != "original-session-flow" || json.Unmarshal(body["recovery"], &recovery) != nil || len(recovery) != 5 || json.Unmarshal(recovery["attempt"], &attempt) != nil || len(attempt) != 5 {
		t.Error("recovery changed the closed original flow/attempt envelope")
		return
	}
	for name, want := range map[string]string{"sendCommandID": "AgICAgICAgICAgICAgICAg"} {
		var got string
		if json.Unmarshal(recovery[name], &got) != nil || got != want {
			t.Error("recovery changed original send correlation")
		}
	}
	for name, want := range map[string]string{"tenantID": "tenant-a", "commandID": "AwMDAwMDAwMDAwMDAwMDAw", "attemptID": "BAQEBAQEBAQEBAQEBAQEBA", "fingerprint": "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"} {
		var got string
		if json.Unmarshal(attempt[name], &got) != nil || got != want {
			t.Error("recovery changed original native attempt identity")
		}
	}
	var version uint64
	var digestVersion, fingerprintVersion uint32
	var digest []byte
	if json.Unmarshal(recovery["expectedVersion"], &version) != nil || version != math.MaxUint64 || json.Unmarshal(recovery["digestKeyVersion"], &digestVersion) != nil || digestVersion != 23 || json.Unmarshal(attempt["fingerprintKeyVersion"], &fingerprintVersion) != nil || fingerprintVersion != 19 || len(recovery["scopeDigest"]) == 0 || recovery["scopeDigest"][0] != '[' || json.Unmarshal(recovery["scopeDigest"], &digest) != nil || len(digest) != 32 || [32]byte(digest) != ([32]byte{1, 2, 255}) {
		t.Error("recovery changed original generations, uint64 version or exact integer-array scope digest")
	}
}
