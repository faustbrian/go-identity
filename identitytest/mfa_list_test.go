package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestMFAListPreservesOriginalCookieAndUnreadNativeResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			const body = `{"native":"unparsed MFA inventory result"}`
			base := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertEmailAddressRead(t, r)
				assertMFAListWire(t, r)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			ambient := &organizationCreateObservedJar{}
			base.Client.Jar = ambient
			originalTransport, originalJar := base.Client.Transport, base.Client.Jar
			base.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("caller redirect policy was invoked")
				return nil
			}
			request := identitytest.MFAListRequest{Client: base.Client, Origin: base.Origin, Session: base.Session}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestMFAList(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("MFA list consumed unavailable response body before handoff", err)
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			got, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(got) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("MFA list consumed, reconstructed or reclassified native response")
			}
			if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || base.Client.Jar != originalJar || base.Client.Transport != originalTransport || base.Client.Timeout != 0 {
				t.Fatal("MFA list followed a redirect or changed caller-owned client custody")
			}
			response, err = identitytest.IdentitytestMFAList(t, ctx, request)
			if err != nil || response == nil || calls.Load() != 2 {
				t.Fatal("second independent MFA list lost original cookie custody", err)
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestMFAListAnonymousNativeDenial(t *testing.T) {
	const body = `{"error":"denied"}`
	base := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertMFAListWire(t, r)
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("anonymous MFA list borrowed ambient authority")
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, body)
	}))
	ambient := &organizationCreateObservedJar{}
	base.Client.Jar = ambient
	response, err := identitytest.IdentitytestMFAList(t, t.Context(), identitytest.MFAListRequest{Client: base.Client, Origin: base.Origin})
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("MFA list reclassified native anonymous denial", err)
	}
	got, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil || string(got) != body || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("MFA list consumed anonymous denial or used ambient credentials")
	}
}

func TestIdentitytestMFAListRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*identitytest.MFAListRequest)
	}{
		{"unadopted session", func(r *identitytest.MFAListRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"no client", func(r *identitytest.MFAListRequest) { r.Client = nil }},
		{"query in origin", func(r *identitytest.MFAListRequest) { r.Origin += "?page=1" }},
		{"unverified TLS", func(r *identitytest.MFAListRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			base := inventoryRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			request := identitytest.MFAListRequest{Client: base.Client, Origin: base.Origin, Session: base.Session}
			test.change(&request)
			response, err := identitytest.IdentitytestMFAList(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid MFA list reached the network or returned a response")
			}
		})
	}
}

func TestIdentitytestMFAListRequestWithholdsBorrowedCustody(t *testing.T) {
	request := identitytest.MFAListRequest{Client: &http.Client{}, Origin: "private-origin", Session: new(identitytest.SessionFixture)}
	if got := fmt.Sprintf("%+v", request); got != "identitytest.MFAListRequest([REDACTED])" {
		t.Fatal("MFA list request exposed borrowed custody in formatting")
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("MFA list request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("MFA list request allowed implicit textual export")
	}
}

func assertMFAListWire(t *testing.T, r *http.Request) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/mfa/list" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Origin") != "https://"+r.Host {
		t.Error("MFA list changed the exact-origin, queryless, bodyless GET")
	}
	for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("MFA list added alternate authority or mutation metadata")
		}
	}
}
