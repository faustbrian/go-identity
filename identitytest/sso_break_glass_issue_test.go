package identitytest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestSSOBreakGlassIssuePreservesOriginalIntentAndExplicitRetry(t *testing.T) {
	var calls atomic.Int32
	var original []byte
	request := ssoBreakGlassIssueRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		wire, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/sso/break-glass/issue" || r.URL.RawQuery != "" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.ProtoMajor != 1 {
			t.Error("issuance changed the selected native request")
		}
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != ssoBreakGlassOriginalCSRF || r.Header.Get("Idempotency-Key") != "original-issuance-key" || len(r.Header.Values("Idempotency-Key")) != 1 || len(r.Header.Values("X-CSRF-Token")) != 1 {
			t.Error("issuance changed the original cookie, synchronizer or key")
		}
		var fields map[string]json.RawMessage
		var body struct {
			OrganizationID string `json:"organizationID"`
			PolicyVersion  uint64 `json:"policyVersion"`
			Recipient      string `json:"recipient"`
			Reason         string `json:"reason"`
		}
		if json.Unmarshal(wire, &fields) != nil || len(fields) != 4 || json.Unmarshal(wire, &body) != nil || body.OrganizationID != "configured-org" || body.PolicyVersion != 7 || body.Recipient != "named-recipient" || body.Reason != "  restore owner access  " {
			t.Error("issuance altered protected intent or added caller-controlled authority")
		}
		if original == nil {
			original = append([]byte(nil), wire...)
		} else if !bytes.Equal(original, wire) {
			t.Error("explicit retry changed original issuance intent")
		}
		http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true})
		w.Header().Set("X-CSRF-Token", "synthetic-replacement-proof")
		_, _ = io.WriteString(w, "native-result-not-parsed")
	}))
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	transport := request.Client.Transport
	for range 2 {
		response, err := identitytest.IdentitytestSSOBreakGlassIssue(t, t.Context(), request)
		if err != nil || response == nil {
			t.Fatal("issuance transport did not return native response", err)
		}
		if response.Request.GetBody != nil {
			t.Error("issuance made the original keyed POST replayable")
		}
		got, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil || string(got) != "native-result-not-parsed" || response.Header.Get("X-CSRF-Token") != "synthetic-replacement-proof" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("issuance consumed or translated native result")
		}
	}
	if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != transport || request.Client.Timeout != 0 {
		t.Fatal("issuance adopted response custody, retried automatically or changed the caller client")
	}
}

func TestIdentitytestSSOBreakGlassIssuePreservesMaximumWireAndConfiguredOrigin(t *testing.T) {
	organization, recipient := strings.Repeat("o", 128), strings.Repeat("r", 128)
	reason := strings.Repeat("é", 512)
	var calls atomic.Int32
	request := ssoBreakGlassIssueRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body struct {
			OrganizationID string `json:"organizationID"`
			PolicyVersion  uint64 `json:"policyVersion"`
			Recipient      string `json:"recipient"`
			Reason         string `json:"reason"`
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil || len(wire) > 8192 || json.Unmarshal(wire, &body) != nil || body.OrganizationID != organization || body.PolicyVersion != ^uint64(0)-1 || body.Recipient != recipient || body.Reason != reason || r.Host != "identity.example.invalid" || r.Header.Get("Origin") != "https://identity.example.invalid" {
			t.Error("issuance truncated native bounds or changed configured HTTP authority")
		}
		w.WriteHeader(http.StatusConflict)
	}))
	request.OrganizationID, request.Recipient, request.Reason = organization, recipient, reason
	request.PolicyVersion = ^uint64(0) - 1
	request.ReferenceOrigin = "https://identity.example.invalid"
	response, err := identitytest.IdentitytestSSOBreakGlassIssue(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("valid native boundary input was rejected", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusConflict || calls.Load() != 1 || request.Reason != reason {
		t.Fatal("issuance changed native conflict or caller-owned input")
	}
}

func TestIdentitytestSSOBreakGlassIssueReturnsUnreadNativeStatus(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 429, 503, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := ssoBreakGlassIssueRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/not-followed")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, "native-unread-result")
				case <-r.Context().Done():
				}
			}))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect callback ran"); return nil }
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestSSOBreakGlassIssue(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("issuance read the unavailable response body before returning", err)
			}
			got, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			deadline, ok := response.Request.Context().Deadline()
			want, _ := ctx.Deadline()
			if readErr != nil || string(got) != "native-unread-result" || response.StatusCode != status || calls.Load() != 1 || !ok || !deadline.Equal(want) {
				t.Fatal("issuance followed redirect, inferred completion or lost caller deadline")
			}
		})
	}
}

func TestIdentitytestSSOBreakGlassIssueRejectsInvalidInputBeforeIO(t *testing.T) {
	var calls atomic.Int32
	base := ssoBreakGlassIssueRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	for _, test := range []struct {
		name   string
		change func(*identitytest.SSOBreakGlassIssueRequest)
	}{
		{"missing client", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Client = nil }},
		{"insecure origin", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Origin = "http://127.0.0.1" }},
		{"insecure reference origin", func(r *identitytest.SSOBreakGlassIssueRequest) { r.ReferenceOrigin = "http://identity.example.invalid" }},
		{"missing session", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Session = identitytest.SessionFixture{} }},
		{"missing csrf", func(r *identitytest.SSOBreakGlassIssueRequest) { r.CSRF = "" }},
		{"malformed csrf", func(r *identitytest.SSOBreakGlassIssueRequest) { r.CSRF = "invalid-proof" }},
		{"missing key", func(r *identitytest.SSOBreakGlassIssueRequest) { r.RequestKey = "" }},
		{"oversized key", func(r *identitytest.SSOBreakGlassIssueRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"missing organization", func(r *identitytest.SSOBreakGlassIssueRequest) { r.OrganizationID = "" }},
		{"organization bound", func(r *identitytest.SSOBreakGlassIssueRequest) { r.OrganizationID = strings.Repeat("o", 129) }},
		{"organization whitespace", func(r *identitytest.SSOBreakGlassIssueRequest) { r.OrganizationID = "org name" }},
		{"organization unicode", func(r *identitytest.SSOBreakGlassIssueRequest) { r.OrganizationID = "org-é" }},
		{"zero policy version", func(r *identitytest.SSOBreakGlassIssueRequest) { r.PolicyVersion = 0 }},
		{"terminal policy version", func(r *identitytest.SSOBreakGlassIssueRequest) { r.PolicyVersion = ^uint64(0) }},
		{"missing recipient", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Recipient = "" }},
		{"recipient bound", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Recipient = strings.Repeat("r", 129) }},
		{"recipient control", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Recipient = "recipient\x7f" }},
		{"recipient whitespace", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Recipient = "recipient name" }},
		{"missing reason", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Reason = "" }},
		{"blank reason", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Reason = " \u2003 " }},
		{"ascii reason bound", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Reason = strings.Repeat("r", 1025) }},
		{"utf8 reason bound", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Reason = strings.Repeat("é", 513) }},
		{"invalid utf8 reason", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Reason = string([]byte{0xff}) }},
		{"control reason", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Reason = "restore\naccess" }},
		{"unicode control reason", func(r *identitytest.SSOBreakGlassIssueRequest) { r.Reason = "restore\u0085access" }},
		{"http2 opt in", func(r *identitytest.SSOBreakGlassIssueRequest) {
			client := *r.Client
			transport := r.Client.Transport.(*http.Transport).Clone()
			transport.ForceAttemptHTTP2 = true
			client.Transport = transport
			r.Client = &client
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := base
			test.change(&request)
			response, err := identitytest.IdentitytestSSOBreakGlassIssue(t, t.Context(), request)
			if response != nil || err == nil || calls.Load() != 0 {
				t.Fatal("invalid issuance reached the server")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := identitytest.IdentitytestSSOBreakGlassIssue(t, ctx, base); out != nil || !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Fatal("cancelled issuance reached server")
	}
	if out, err := identitytest.IdentitytestSSOBreakGlassIssue(t, nil, base); out != nil || err == nil || calls.Load() != 0 {
		t.Fatal("nil context reached server")
	}
	if out, err := identitytest.IdentitytestSSOBreakGlassIssue(nil, t.Context(), base); out != nil || err == nil || calls.Load() != 0 {
		t.Fatal("missing test owner reached server")
	}
	var missingOwner *testing.T
	if out, err := identitytest.IdentitytestSSOBreakGlassIssue(missingOwner, t.Context(), base); out != nil || err == nil || calls.Load() != 0 {
		t.Fatal("typed nil test owner reached server")
	}
}

func TestIdentitytestSSOBreakGlassIssueBoundsIOAndCleansUp(t *testing.T) {
	request := ssoBreakGlassIssueRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("owned response", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSSOBreakGlassIssue(t, t.Context(), request)
		if err != nil {
			t.Fatal("issuance did not return headers", err)
		}
	})
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup left response usable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	response, err := identitytest.IdentitytestSSOBreakGlassIssue(t, ctx, request)
	if err != nil {
		t.Fatal("issuance failed before response headers", err)
	}
	defer response.Body.Close()
	if _, err = io.ReadAll(response.Body); err == nil {
		t.Fatal("response read outlived caller deadline")
	}
}

func TestIdentitytestSSOBreakGlassIssueRedactsPrivateInput(t *testing.T) {
	request := identitytest.SSOBreakGlassIssueRequest{Origin: "https://private.invalid", CSRF: "private-proof", RequestKey: "private-key", OrganizationID: "private-org", Recipient: "private-recipient", Reason: "private-reason"}
	for _, got := range []string{fmt.Sprint(request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(got, "private") {
			t.Fatal("request formatting disclosed private input")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("request allowed implicit export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("request allowed text export")
	}
	for _, jsonHandler := range []bool{false, true} {
		var output bytes.Buffer
		var handler slog.Handler = slog.NewTextHandler(&output, nil)
		if jsonHandler {
			handler = slog.NewJSONHandler(&output, nil)
		}
		slog.New(handler).Info("issuance", "request", request)
		if strings.Contains(output.String(), "private") {
			t.Fatal("structured logging disclosed private input")
		}
	}
}

func TestIdentitytestSSOBreakGlassIssueHonorsClientTimeoutWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	request := ssoBreakGlassIssueRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	request.Client.Timeout = 50 * time.Millisecond
	response, err := identitytest.IdentitytestSSOBreakGlassIssue(t, t.Context(), request)
	if response != nil || err == nil || calls.Load() != 1 || request.Client.Timeout != 50*time.Millisecond {
		t.Fatal("issuance lost the earlier client deadline or retried an uncertain send")
	}
	for _, private := range []string{request.Origin, request.CSRF, request.RequestKey, request.OrganizationID, request.Recipient, request.Reason} {
		if strings.Contains(err.Error(), private) {
			t.Fatal("transport failure disclosed private issuance input")
		}
	}
}

const ssoBreakGlassOriginalCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func ssoBreakGlassIssueRequest(t *testing.T, handler http.Handler) identitytest.SSOBreakGlassIssueRequest {
	t.Helper()
	base := inventoryRequest(t, handler)
	return identitytest.SSOBreakGlassIssueRequest{Client: base.Client, Origin: base.Origin, Session: *base.Session,
		CSRF: ssoBreakGlassOriginalCSRF, RequestKey: "original-issuance-key", OrganizationID: "configured-org", PolicyVersion: 7, Recipient: "named-recipient", Reason: "  restore owner access  "}
}
