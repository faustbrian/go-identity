package identitytest_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestSSOProviderCredentialsRotatePreservesOriginalIntentAndExplicitRetry(t *testing.T) {
	var calls atomic.Int32
	var original []byte
	const native = `{"providerID":"Provider-A","version":3,"active":true,"reconciliationRequired":false,"completion":{"native":"unparsed"}}`
	request := ssoCredentialsRotateRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		wire, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/sso/provider/credentials-rotate" || r.URL.RawQuery != "" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" {
			t.Error("rotation changed the selected native request")
		}
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != ssoRotateOriginalCSRF || r.Header.Get("Idempotency-Key") != "original-rotation-key" || len(r.Header.Values("Idempotency-Key")) != 1 || len(r.Header.Values("X-CSRF-Token")) != 1 {
			t.Error("rotation changed the original cookie, synchronizer or key")
		}
		var body struct {
			ProviderID      string                                                     `json:"providerID"`
			ExpectedVersion uint64                                                     `json:"expectedVersion"`
			Reference       struct{ Envelope, Generation, IssuedAt, ExpiresAt string } `json:"credentialReference"`
			Overlap         struct {
				Mode string `json:"mode"`
			} `json:"overlapPolicy"`
		}
		decoder := json.NewDecoder(bytes.NewReader(wire))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || body.ProviderID != "Provider-A" || body.ExpectedVersion != 2 || body.Reference.Envelope != base64.RawURLEncoding.EncodeToString([]byte("synthetic-existing-encrypted-envelope")) || body.Reference.Generation != "2" || body.Reference.IssuedAt != "2026-12-01T10:00:00.123456Z" || body.Reference.ExpiresAt != "2026-12-01T10:01:00.123456Z" || body.Overlap.Mode != "none" {
			t.Error("rotation rebuilt the encrypted reference, timestamp or no-overlap intent")
		}
		if original == nil {
			original = append([]byte(nil), wire...)
		} else if !bytes.Equal(original, wire) {
			t.Error("explicit retry changed original intent")
		}
		http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true})
		w.Header().Set("X-CSRF-Token", "synthetic-replacement-proof")
		_, _ = io.WriteString(w, native)
	}))
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	transport := request.Client.Transport
	for range 2 {
		response, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, t.Context(), request)
		if err != nil || response == nil {
			t.Fatal("rotation transport did not return native response", err)
		}
		if response.Request.GetBody != nil {
			t.Error("rotation made the original keyed POST replayable")
		}
		got, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil || string(got) != native || response.Header.Get("X-CSRF-Token") != "synthetic-replacement-proof" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("rotation consumed or translated native result")
		}
	}
	if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != transport || request.Client.Timeout != 0 {
		t.Fatal("rotation adopted response custody, retried automatically or changed the caller client")
	}
}

const ssoRotateOriginalCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestIdentitytestSSOProviderCredentialsRotatePreservesMaximumWireAndConfiguredOrigin(t *testing.T) {
	envelope := bytes.Repeat([]byte{0x42}, 32768)
	provider := strings.Repeat("p", 128)
	var calls atomic.Int32
	request := ssoCredentialsRotateRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body struct {
			ProviderID string                                                     `json:"providerID"`
			Version    uint64                                                     `json:"expectedVersion"`
			Reference  struct{ Envelope, Generation, IssuedAt, ExpiresAt string } `json:"credentialReference"`
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil || len(wire) <= 16384 || len(wire) > 65536 || json.Unmarshal(wire, &body) != nil || body.ProviderID != provider || body.Version != ^uint64(0)-1 || body.Reference.Generation != "18446744073709551615" || body.Reference.Envelope != base64.RawURLEncoding.EncodeToString(envelope) || body.Reference.ExpiresAt != "9999-12-31T23:59:59.999999Z" || r.Host != "identity.example.invalid" || r.Header.Get("Origin") != "https://identity.example.invalid" {
			t.Error("rotation truncated valid wire bounds or changed configured HTTP authority")
		}
		w.WriteHeader(http.StatusConflict)
	}))
	request.ProviderID, request.ExpectedVersion, request.Generation = provider, ^uint64(0)-1, ^uint64(0)
	request.CredentialEnvelope = envelope
	request.ExpiresAt = time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC)
	request.ReferenceOrigin = "https://identity.example.invalid"
	response, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("valid native boundary input was rejected", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusConflict || calls.Load() != 1 || !bytes.Equal(request.CredentialEnvelope, envelope) {
		t.Fatal("rotation changed native conflict or caller-owned input")
	}
}

func TestIdentitytestSSOProviderCredentialsRotateReturnsUnreadNativeStatus(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := ssoCredentialsRotateRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/not-followed")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, `{"native":"unchanged"}`)
				case <-r.Context().Done():
				}
			}))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect callback ran"); return nil }
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("rotation read the unavailable response body before returning", err)
			}
			got, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			deadline, ok := response.Request.Context().Deadline()
			want, _ := ctx.Deadline()
			if readErr != nil || string(got) != `{"native":"unchanged"}` || response.StatusCode != status || calls.Load() != 1 || !ok || !deadline.Equal(want) {
				t.Fatal("rotation followed redirect, inferred completion or lost caller deadline")
			}
		})
	}
}

func TestIdentitytestSSOProviderCredentialsRotateRejectsInvalidInputBeforeIO(t *testing.T) {
	var calls atomic.Int32
	base := ssoCredentialsRotateRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	for _, test := range []struct {
		name   string
		change func(*identitytest.SSOProviderCredentialsRotateRequest)
	}{
		{"missing client", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.Client = nil }},
		{"missing session", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.Session = identitytest.SessionFixture{} }},
		{"missing csrf", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.CSRF = "" }},
		{"missing key", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.RequestKey = "" }},
		{"missing provider", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.ProviderID = "" }},
		{"provider bound", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.ProviderID = strings.Repeat("p", 129) }},
		{"zero version", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.ExpectedVersion = 0 }},
		{"terminal version", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.ExpectedVersion = ^uint64(0) }},
		{"missing envelope", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.CredentialEnvelope = nil }},
		{"envelope bound", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.CredentialEnvelope = make([]byte, 32769) }},
		{"zero generation", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.Generation = 0 }},
		{"missing issued", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.IssuedAt = time.Time{} }},
		{"missing expires", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.ExpiresAt = time.Time{} }},
		{"non-UTC issued", func(r *identitytest.SSOProviderCredentialsRotateRequest) {
			r.IssuedAt = r.IssuedAt.In(time.FixedZone("offset", 3600))
		}},
		{"sub-microsecond issued", func(r *identitytest.SSOProviderCredentialsRotateRequest) {
			r.IssuedAt = r.IssuedAt.Add(time.Nanosecond)
		}},
		{"invalid lifetime", func(r *identitytest.SSOProviderCredentialsRotateRequest) { r.ExpiresAt = r.IssuedAt }},
		{"out of wire year", func(r *identitytest.SSOProviderCredentialsRotateRequest) {
			r.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := base
			test.change(&request)
			response, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, t.Context(), request)
			if response != nil || err == nil || calls.Load() != 0 {
				t.Fatal("invalid rotation reached the server")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, ctx, base); out != nil || !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Fatal("cancelled rotation reached server")
	}
	if out, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, nil, base); out != nil || err == nil || calls.Load() != 0 {
		t.Fatal("nil context reached server")
	}
	if out, err := identitytest.IdentitytestSSOProviderCredentialsRotate(nil, t.Context(), base); out != nil || err == nil || calls.Load() != 0 {
		t.Fatal("missing test owner reached server")
	}
}

func TestIdentitytestSSOProviderCredentialsRotateBoundsIOAndCleansUp(t *testing.T) {
	request := ssoCredentialsRotateRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("owned response", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSSOProviderCredentialsRotate(t, t.Context(), request)
		if err != nil {
			t.Fatal("rotation failed", err)
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("rotation lost bounded response lifetime")
		}
	})
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup left response usable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	response, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, ctx, request)
	if err != nil {
		t.Fatal("rotation failed before response headers", err)
	}
	defer response.Body.Close()
	if _, err = io.ReadAll(response.Body); err == nil {
		t.Fatal("response read outlived caller deadline")
	}
}

func TestIdentitytestSSOProviderCredentialsRotateRedactsPrivateInput(t *testing.T) {
	request := identitytest.SSOProviderCredentialsRotateRequest{Origin: "https://private.invalid", CSRF: "private-proof", RequestKey: "private-key", ProviderID: "private-provider", CredentialEnvelope: []byte("private-envelope")}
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
}

func TestIdentitytestSSOProviderCredentialsRotateHonorsClientTimeoutWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	request := ssoCredentialsRotateRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	request.Client.Timeout = 50 * time.Millisecond
	response, err := identitytest.IdentitytestSSOProviderCredentialsRotate(t, t.Context(), request)
	if response != nil || err == nil || calls.Load() != 1 || request.Client.Timeout != 50*time.Millisecond {
		t.Fatal("rotation lost the earlier client deadline or retried an uncertain send")
	}
	for _, private := range []string{request.Origin, request.CSRF, request.RequestKey, request.ProviderID, string(request.CredentialEnvelope)} {
		if strings.Contains(err.Error(), private) {
			t.Fatal("transport failure disclosed private rotation input")
		}
	}
}

func ssoCredentialsRotateRequest(t *testing.T, handler http.Handler) identitytest.SSOProviderCredentialsRotateRequest {
	t.Helper()
	base := inventoryRequest(t, handler)
	issued := time.Date(2026, 12, 1, 10, 0, 0, 123456000, time.UTC)
	return identitytest.SSOProviderCredentialsRotateRequest{Client: base.Client, Origin: base.Origin, ReferenceOrigin: base.Origin, Session: *base.Session,
		CSRF: ssoRotateOriginalCSRF, RequestKey: "original-rotation-key", ProviderID: "Provider-A", ExpectedVersion: 2, CredentialEnvelope: []byte("synthetic-existing-encrypted-envelope"), Generation: 2, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}
}
