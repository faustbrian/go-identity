package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const (
	phoneResetCommand  = "AAAAAAAAAAAAAAAAAAAAAg"
	phoneResetRisk     = "AAAAAAAAAAAAAAAAAAAAAw"
	phoneResetToken    = "synthetic-private-original-reset-token"
	phoneResetPassword = "synthetic-private-new-password"
)

// These are consumer transport tests, not delivery, reset-commit, password or
// session-revocation proof. Those effects belong to the native reference test.
func TestIdentitytestPhonePasswordResetPreservesOriginalWireAndUnreadResponse(t *testing.T) {
	for _, complete := range []bool{false, true} {
		for _, status := range []int{http.StatusAccepted, http.StatusForbidden, http.StatusTemporaryRedirect} {
			name := fmt.Sprintf("request-%d", status)
			if complete {
				name = fmt.Sprintf("complete-%d", status)
			}
			t.Run(name, func(t *testing.T) {
				var calls atomic.Int32
				release := make(chan struct{}, 1)
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					path, key := "/v1/phone/password-reset-request", "original-phone-reset-key"
					want := `{"commandID":"` + phoneResetCommand + `","riskIssuanceCommandID":"` + phoneResetRisk + `","flowID":"` + loginFlow + `","number":"+12025550123"}`
					if complete {
						path, key = "/v1/phone/password-reset-complete", ""
						want = `{"commandID":"` + phoneResetCommand + `","riskIssuanceCommandID":"` + phoneResetRisk + `","flowID":"` + loginFlow + `","token":"` + phoneResetToken + `","phoneCode":"001234","totpCode":"005678","newPassword":"` + phoneResetPassword + `"}`
					}
					body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
					defer clear(body)
					flow, flowErr := r.Cookie("__Host-identity_flow")
					device, deviceErr := r.Cookie("__Host-identity_device")
					if err != nil || string(body) != want || r.URL.Path != path || r.URL.RawQuery != "" || r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != key || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" || flowErr != nil || deviceErr != nil || flow.Value != "synthetic-original-flow" || device.Value != "synthetic-original-device" {
						t.Error("phone reset changed original wire, browser or attempt custody")
					}
					w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
					w.Header().Set("X-Native-Outcome", "untouched")
					w.WriteHeader(status)
					w.(http.Flusher).Flush()
					select {
					case <-release:
						io.WriteString(w, `{"accepted":true,"commandID":"`+phoneResetCommand+`"}`)
					case <-r.Context().Done():
					}
				}))
				t.Cleanup(server.Close)
				req := phonePasswordResetRequest(t, server)
				transport, jar, redirect := req.Client.Transport, req.Client.Jar, &atomic.Int32{}
				req.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirect.Add(1); return nil }
				var response *http.Response
				var err error
				if complete {
					response, err = identitytest.IdentitytestPhonePasswordResetComplete(t, t.Context(), phonePasswordResetCompleteRequest(req))
				} else {
					response, err = identitytest.IdentitytestPhonePasswordResetRequest(t, t.Context(), req)
				}
				if err != nil || response == nil {
					t.Fatal("phone reset failed to return native response headers without reading the body")
				}
				defer response.Body.Close()
				release <- struct{}{}
				body, readErr := io.ReadAll(response.Body)
				deadline, bounded := response.Request.Context().Deadline()
				if readErr != nil || string(body) != `{"accepted":true,"commandID":"`+phoneResetCommand+`"}` || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "untouched" || response.Header.Get("Location") != server.URL+"/must-not-follow" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
					t.Fatal("phone reset reclassified the native result or changed response lifetime/custody")
				}
				if calls.Load() != 1 || redirect.Load() != 0 || req.Client.Transport != transport || req.Client.Jar != jar || req.Client.Timeout != 0 {
					t.Fatal("phone reset retried, followed a redirect or changed the caller's client")
				}
			})
		}
	}
}

func TestIdentitytestPhonePasswordResetRejectsInvalidRequestBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PhonePasswordResetRequest)
	}{
		{"missing client", func(r *identitytest.PhonePasswordResetRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.PhonePasswordResetRequest) { r.Client.Jar = nil }},
		{"unverified TLS", func(r *identitytest.PhonePasswordResetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP", func(r *identitytest.PhonePasswordResetRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"origin path", func(r *identitytest.PhonePasswordResetRequest) { r.Origin += "/private" }},
		{"missing flow", func(r *identitytest.PhonePasswordResetRequest) { r.FlowID = "" }},
		{"invalid command", func(r *identitytest.PhonePasswordResetRequest) { r.CommandID = "private" }},
		{"missing risk command", func(r *identitytest.PhonePasswordResetRequest) { r.RiskIssuanceCommandID = "" }},
		{"same risk command", func(r *identitytest.PhonePasswordResetRequest) { r.RiskIssuanceCommandID = r.CommandID }},
		{"missing key", func(r *identitytest.PhonePasswordResetRequest) { r.RequestKey = "" }},
		{"invalid key", func(r *identitytest.PhonePasswordResetRequest) { r.RequestKey = "private key" }},
		{"missing number", func(r *identitytest.PhonePasswordResetRequest) { r.Number = "" }},
		{"number normalization", func(r *identitytest.PhonePasswordResetRequest) { r.Number = "+1 2025550123" }},
		{"oversized number", func(r *identitytest.PhonePasswordResetRequest) { r.Number = "+" + strings.Repeat("1", 16) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := phonePasswordResetRequest(t, server)
			test.change(&req)
			response, err := identitytest.IdentitytestPhonePasswordResetRequest(t, t.Context(), req)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid phone reset request was not rejected without disclosure")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid phone reset request reached the network")
	}
}

func TestIdentitytestPhonePasswordResetRejectsInvalidCompletionBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PhonePasswordResetCompleteRequest)
	}{
		{"missing flow", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.FlowID = "" }},
		{"invalid command", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.CommandID = "private" }},
		{"missing risk command", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.RiskIssuanceCommandID = "" }},
		{"same risk command", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.RiskIssuanceCommandID = r.CommandID }},
		{"missing token", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.Token = "" }},
		{"short token", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.Token = strings.Repeat("x", 31) }},
		{"oversized token", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.Token = strings.Repeat("x", 4097) }},
		{"invalid token UTF8", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.Token += string([]byte{0xff}) }},
		{"missing phone code", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.PhoneCode = "" }},
		{"short phone code", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.PhoneCode = "123" }},
		{"oversized phone code", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.PhoneCode = strings.Repeat("1", 129) }},
		{"control phone code", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.PhoneCode = "00123\n" }},
		{"missing independent TOTP", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.TOTPCode = "" }},
		{"control TOTP", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.TOTPCode = "00123\n" }},
		{"missing password", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.NewPassword = "" }},
		{"invalid password UTF8", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.NewPassword = string([]byte{0xff}) }},
		{"oversized password", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.NewPassword = strings.Repeat("x", 16385) }},
		{"encoded overflow", func(r *identitytest.PhonePasswordResetCompleteRequest) { r.NewPassword = strings.Repeat("\x00", 3000) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := phonePasswordResetCompleteRequest(phonePasswordResetRequest(t, server))
			test.change(&req)
			response, err := identitytest.IdentitytestPhonePasswordResetComplete(t, t.Context(), req)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid reset completion was not rejected without disclosure")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid phone reset completion reached the network")
	}
}

func TestIdentitytestPhonePasswordResetCancellationAndTransportFailureDoNotRetry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("cannot close synthetic uncertain connection")
			return
		}
		connection.Close()
	}))
	t.Cleanup(server.Close)
	for _, complete := range []bool{false, true} {
		req := phonePasswordResetRequest(t, server)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		invoke := func(ctx context.Context) (*http.Response, error) {
			if complete {
				return identitytest.IdentitytestPhonePasswordResetComplete(t, ctx, phonePasswordResetCompleteRequest(req))
			}
			return identitytest.IdentitytestPhonePasswordResetRequest(t, ctx, req)
		}
		if response, err := invoke(ctx); response != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("phone reset lost caller cancellation identity")
		}
		before := calls.Load()
		if response, err := invoke(t.Context()); response != nil || err == nil || strings.Contains(err.Error(), "https") || strings.Contains(err.Error(), "private") || calls.Load() != before+1 {
			t.Fatal("uncertain phone reset IO retried or disclosed transport details")
		}
	}
}

func TestIdentitytestPhonePasswordResetCustodyCannotBeSerialized(t *testing.T) {
	requests := []interface {
		MarshalText() ([]byte, error)
	}{
		identitytest.PhonePasswordResetRequest{Number: "private-number", RequestKey: "private-key"},
		identitytest.PhonePasswordResetCompleteRequest{Token: "private-token", PhoneCode: "private-code", TOTPCode: "private-totp", NewPassword: "private-password"},
	}
	for _, req := range requests {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, req), "private") {
				t.Fatal("reset formatting disclosed original fixture custody")
			}
		}
		if data, err := json.Marshal(req); err == nil || len(data) != 0 {
			t.Fatal("reset JSON serialization disclosed private custody")
		}
		if data, err := req.MarshalText(); err == nil || len(data) != 0 {
			t.Fatal("reset text serialization disclosed private custody")
		}
	}
}

func phonePasswordResetRequest(t *testing.T, server *httptest.Server) identitytest.PhonePasswordResetRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal("invalid synthetic loopback origin")
	}
	login.Client.Jar.SetCookies(origin, []*http.Cookie{
		{Name: "__Host-identity_flow", Value: "synthetic-original-flow", Path: "/", Secure: true, HttpOnly: true},
		{Name: "__Host-identity_device", Value: "synthetic-original-device", Path: "/", Secure: true, HttpOnly: true},
	})
	return identitytest.PhonePasswordResetRequest{
		Client: login.Client, Origin: login.Origin, FlowID: identity.PreAuthTransactionID(loginFlow),
		CommandID: identity.CommandID(phoneResetCommand), RiskIssuanceCommandID: identity.CommandID(phoneResetRisk),
		RequestKey: "original-phone-reset-key", Number: "+12025550123",
	}
}

func phonePasswordResetCompleteRequest(req identitytest.PhonePasswordResetRequest) identitytest.PhonePasswordResetCompleteRequest {
	return identitytest.PhonePasswordResetCompleteRequest{
		Client: req.Client, Origin: req.Origin, FlowID: req.FlowID, CommandID: req.CommandID,
		RiskIssuanceCommandID: req.RiskIssuanceCommandID, Token: phoneResetToken,
		PhoneCode: "001234", TOTPCode: "005678", NewPassword: phoneResetPassword,
	}
}
