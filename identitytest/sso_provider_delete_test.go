package identitytest_test

import (
	"context"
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

const ssoDeleteOriginalCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestIdentitytestSSOProviderDeletePreservesOriginalAdmissionAndExplicitRepeat(t *testing.T) {
	for _, test := range []struct {
		name     string
		provider string
		version  uint64
		origin   string
	}{
		{"original", "Provider-A", 7, ""},
		{"native bounds and configured authority", strings.Repeat("p", 128), ^uint64(0) - 1, "https://identity.example.invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			const native = `{"cascade":{"cascadeID":"AQEBAQEBAQEBAQEBAQEBAQ","generation":1,"status":"deletion-pending","externalLimitations":[]}}`
			request := ssoProviderDeleteRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				expectedCSRF := ssoDeleteOriginalCSRF
				if call > 1 {
					expectedCSRF = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
				}
				wire, err := io.ReadAll(r.Body)
				var fields map[string]json.RawMessage
				var body struct {
					ProviderID      string `json:"providerID"`
					ExpectedVersion uint64 `json:"expectedVersion"`
				}
				if err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/sso/provider/delete" || r.URL.RawQuery != "" || json.Unmarshal(wire, &fields) != nil || len(fields) != 2 || json.Unmarshal(wire, &body) != nil || body.ProviderID != test.provider || body.ExpectedVersion != test.version {
					t.Error("deletion admission changed the exact native request")
				}
				origin := "https://" + r.Host
				if test.origin != "" && origin != test.origin {
					t.Error("configured HTTP authority was not retained")
				}
				cookie, cookieErr := r.Cookie("__Host-identity")
				if cookieErr != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || len(r.Header.Values("Idempotency-Key")) != 0 || r.Header.Get("X-CSRF-Token") != expectedCSRF || len(r.Header.Values("X-CSRF-Token")) != 1 {
					t.Error("deletion admission changed original browser custody or added key authority")
				}
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true})
				w.Header().Set("X-CSRF-Token", "synthetic-replacement-proof")
				_, _ = io.WriteString(w, native)
			}))
			request.ProviderID, request.ExpectedVersion = test.provider, test.version
			if test.origin != "" {
				request.ReferenceOrigin = test.origin
			}
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			transport := request.Client.Transport
			for range 2 {
				response, err := identitytest.IdentitytestSSOProviderDelete(t, t.Context(), request)
				if err != nil || response == nil {
					t.Fatal("deletion transport failed", err)
				}
				got, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(got) != native || response.Request.GetBody != nil || response.Header.Get("X-CSRF-Token") != "synthetic-replacement-proof" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("deletion admission changed the raw pending receipt or request custody")
				}
				// Only the caller selects current proof; original admission intent stays fixed.
				request.CSRF = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
			}
			if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("deletion admission retried implicitly or adopted browser custody")
			}
		})
	}
}

func TestIdentitytestSSOProviderDeleteReturnsUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := ssoProviderDeleteRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/not-followed")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, `{"native":"unparsed admission result"}`)
				case <-r.Context().Done():
				}
			}))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect callback ran"); return nil }
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestSSOProviderDelete(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("helper read unavailable response data before returning", err)
			}
			got, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			want, _ := ctx.Deadline()
			if readErr != nil || string(got) != `{"native":"unparsed admission result"}` || response.StatusCode != status || calls.Load() != 1 || !bounded || !deadline.Equal(want) {
				t.Fatal("helper changed native response, followed redirect or lost caller deadline")
			}
		})
	}
}

func TestIdentitytestSSOProviderDeleteRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	base := ssoProviderDeleteRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	for _, test := range []struct {
		name   string
		change func(*identitytest.SSOProviderDeleteRequest)
	}{
		{"missing client", func(r *identitytest.SSOProviderDeleteRequest) { r.Client = nil }},
		{"missing session", func(r *identitytest.SSOProviderDeleteRequest) { r.Session = identitytest.SessionFixture{} }},
		{"missing csrf", func(r *identitytest.SSOProviderDeleteRequest) { r.CSRF = "" }},
		{"missing provider", func(r *identitytest.SSOProviderDeleteRequest) { r.ProviderID = "" }},
		{"provider bound", func(r *identitytest.SSOProviderDeleteRequest) { r.ProviderID = strings.Repeat("p", 129) }},
		{"provider grammar", func(r *identitytest.SSOProviderDeleteRequest) { r.ProviderID = "provider name" }},
		{"zero version", func(r *identitytest.SSOProviderDeleteRequest) { r.ExpectedVersion = 0 }},
		{"terminal version", func(r *identitytest.SSOProviderDeleteRequest) { r.ExpectedVersion = ^uint64(0) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := base
			test.change(&request)
			if out, err := identitytest.IdentitytestSSOProviderDelete(t, t.Context(), request); out != nil || err == nil || calls.Load() != 0 {
				t.Fatal("invalid deletion admission reached server")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := identitytest.IdentitytestSSOProviderDelete(t, ctx, base); out != nil || !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Fatal("cancelled admission reached server")
	}
	if out, err := identitytest.IdentitytestSSOProviderDelete(t, nil, base); out != nil || err == nil || calls.Load() != 0 {
		t.Fatal("nil context reached server")
	}
	if out, err := identitytest.IdentitytestSSOProviderDelete(nil, t.Context(), base); out != nil || err == nil || calls.Load() != 0 {
		t.Fatal("missing owner reached server")
	}
}

func TestIdentitytestSSOProviderDeleteBoundsResponseLifetimeAndCleanup(t *testing.T) {
	request := ssoProviderDeleteRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("owned response", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSSOProviderDelete(t, t.Context(), request)
		if err != nil {
			t.Fatal("deletion transport failed", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("admission response lost finite lifetime")
		}
	})
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup left response usable")
	}
	request.Client.Timeout = 50 * time.Millisecond
	response, err := identitytest.IdentitytestSSOProviderDelete(t, t.Context(), request)
	if err != nil {
		t.Fatal("admission did not return headers", err)
	}
	defer response.Body.Close()
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("response exceeded earlier client timeout")
	}
}

func TestIdentitytestSSOProviderDeleteRedactsPrivateInput(t *testing.T) {
	request := identitytest.SSOProviderDeleteRequest{Origin: "https://private.invalid", CSRF: "private-proof", ProviderID: "private-provider"}
	for _, got := range []string{fmt.Sprint(request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(got, "private") {
			t.Fatal("formatting disclosed private deletion input")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("request allowed implicit export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("request allowed text export")
	}
}

func ssoProviderDeleteRequest(t *testing.T, handler http.Handler) identitytest.SSOProviderDeleteRequest {
	t.Helper()
	base := inventoryRequest(t, handler)
	return identitytest.SSOProviderDeleteRequest{Client: base.Client, Origin: base.Origin, ReferenceOrigin: base.Origin, Session: *base.Session, CSRF: ssoDeleteOriginalCSRF, ProviderID: "Provider-A", ExpectedVersion: 7}
}
