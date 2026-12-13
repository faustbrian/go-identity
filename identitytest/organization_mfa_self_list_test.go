package identitytest_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationMFASelfListPreservesCookiePageAndOpaqueCursor(t *testing.T) {
	for _, shape := range []struct {
		limit  uint16
		cursor string
	}{
		{1, ""},
		{200, strings.Repeat("aZ09_-", 85) + "_-"},
		{2, "Not-a_Canonical-NativeCursor"},
	} {
		t.Run(strconv.Itoa(int(shape.limit)), func(t *testing.T) {
			const next = "Original_Native-Continuation"
			const page = `{"organizations":[{"id":"org-a","name":"Original name","slug":"original","version":7}],"nextCursor":"` + next + `"}`
			var calls atomic.Int32
			request := organizationMFASelfListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				cursor := shape.cursor
				if call == 2 {
					cursor = next
				}
				assertOrganizationMFASelfListWire(t, r, shape.limit, cursor, true)
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				if call == 1 {
					_, _ = io.WriteString(w, page)
				} else {
					_, _ = io.WriteString(w, `{"organizations":[]}`)
				}
			}))
			request.Limit, request.Cursor = shape.limit, shape.cursor
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			response, err := identitytest.IdentitytestOrganizationMFASelfList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("original cookie self-page failed", err)
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != page || calls.Load() != 1 || request.Cursor != shape.cursor {
				t.Fatal("self-list changed the page or automatically followed its cursor")
			}
			request.Cursor = next
			response, err = identitytest.IdentitytestOrganizationMFASelfList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("explicit original continuation failed", err)
			}
			body, readErr = io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"organizations":[]}` || calls.Load() != 2 || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("self-list changed the empty page, original cookie or caller custody")
			}
		})
	}
}

func TestIdentitytestOrganizationMFASelfListPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 429, 503, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			request := organizationMFASelfListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertOrganizationMFASelfListWire(t, r, 1, "", true)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-not-adopted", Secure: true})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("self-list invoked the caller's redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestOrganizationMFASelfList(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("self-list consumed the withheld body before handoff", err)
			}
			defer response.Body.Close()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Retry-After") != "7" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 {
				t.Fatal("self-list consumed, translated or rebuilt the native response")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 {
				t.Fatal("self-list extended the deadline, followed a redirect or retried")
			}
		})
	}
}

func TestIdentitytestOrganizationMFASelfListAnonymousNativeDenial(t *testing.T) {
	const body = `{"error":"denied"}`
	var calls atomic.Int32
	request := organizationMFASelfListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertOrganizationMFASelfListWire(t, r, 1, "", false)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, body)
	}))
	request.Session = nil
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestOrganizationMFASelfList(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("self-list reclassified anonymous HTTP completion", err)
	}
	defer response.Body.Close()
	read, readErr := io.ReadAll(response.Body)
	if readErr != nil || string(read) != body || response.StatusCode != http.StatusForbidden || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous self-list acquired authority or changed native denial")
	}
}

func TestIdentitytestOrganizationMFASelfListRejectsInvalidInputsBeforeHTTP(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.OrganizationMFASelfListRequest)
	}{
		{"zero limit", func(r *identitytest.OrganizationMFASelfListRequest) { r.Limit = 0 }},
		{"over limit", func(r *identitytest.OrganizationMFASelfListRequest) { r.Limit = 201 }},
		{"long cursor", func(r *identitytest.OrganizationMFASelfListRequest) { r.Cursor = strings.Repeat("a", 513) }},
		{"padded cursor", func(r *identitytest.OrganizationMFASelfListRequest) { r.Cursor = "original=" }},
		{"cursor whitespace", func(r *identitytest.OrganizationMFASelfListRequest) { r.Cursor = "original cursor" }},
		{"cursor selector", func(r *identitytest.OrganizationMFASelfListRequest) { r.Cursor = "original&userID=other" }},
		{"non ASCII cursor", func(r *identitytest.OrganizationMFASelfListRequest) { r.Cursor = "original-ä" }},
		{"unadopted session", func(r *identitytest.OrganizationMFASelfListRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.OrganizationMFASelfListRequest) {
			other := organizationMFASelfListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("foreign fixture used") }))
			r.Session = other.Session
		}},
		{"nil client", func(r *identitytest.OrganizationMFASelfListRequest) { r.Client = nil }},
		{"no origin", func(r *identitytest.OrganizationMFASelfListRequest) { r.Origin = "" }},
		{"HTTP origin", func(r *identitytest.OrganizationMFASelfListRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"foreign host", func(r *identitytest.OrganizationMFASelfListRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.OrganizationMFASelfListRequest) { r.Origin += "/" }},
		{"origin selector", func(r *identitytest.OrganizationMFASelfListRequest) { r.Origin += "?userID=other" }},
		{"unverified TLS", func(r *identitytest.OrganizationMFASelfListRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.OrganizationMFASelfListRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := organizationMFASelfListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestOrganizationMFASelfList(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid self-list reached HTTP or returned a response")
			}
		})
	}
}

func TestIdentitytestOrganizationMFASelfListLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestOrganizationMFASelfList(owner, context.Background(), identitytest.OrganizationMFASelfListRequest{}); response != nil || err == nil {
			t.Fatal("self-list accepted an absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestOrganizationMFASelfList(t, nil, identitytest.OrganizationMFASelfListRequest{}); response != nil || err == nil {
		t.Fatal("self-list accepted an absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOrganizationMFASelfList(t, ctx, identitytest.OrganizationMFASelfListRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("self-list lost original cancellation")
	}
	var expired identitytest.OrganizationMFASelfListRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = organizationMFASelfListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("cleaned-up fixture reached HTTP") }))
	})
	if response, err := identitytest.IdentitytestOrganizationMFASelfList(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("self-list accepted a cleaned-up fixture")
	}
	request := organizationMFASelfListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOrganizationMFASelfList(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("self-list canceled the native body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("self-list failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("cleanup failed to cancel self-list IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("cleanup failed to close the self-list response")
	}
}

func TestIdentitytestOrganizationMFASelfListInFlightCancellationAndNoRetry(t *testing.T) {
	for _, mode := range []string{"context", "client timeout", "transport failure", "untrusted TLS"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			request := organizationMFASelfListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "transport failure" {
					connection, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot exercise failed native read")
						return
					}
					_ = connection.Close()
					return
				}
				<-r.Context().Done()
			}))
			request.Cursor = "Original_Private-Cursor"
			ctx := t.Context()
			switch mode {
			case "context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			case "client timeout":
				request.Client.Timeout = 200 * time.Millisecond
			case "untrusted TLS":
				request.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = x509.NewCertPool()
			}
			response, err := identitytest.IdentitytestOrganizationMFASelfList(t, ctx, request)
			wantCalls := int32(1)
			if mode == "untrusted TLS" {
				wantCalls = 0
			}
			if response != nil || err == nil || calls.Load() != wantCalls {
				t.Fatal("self-list lost cancellation, fabricated a response or retried")
			}
			if mode == "context" {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("self-list lost original context deadline")
				}
			} else if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable {
				t.Fatal("self-list exposed private transport failure")
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), request.Cursor) || strings.Contains(err.Error(), "synthetic") {
				t.Fatal("self-list error exposed borrowed credentials or transport details")
			}
		})
	}
}

func TestOrganizationMFASelfListRequestRedactsCustody(t *testing.T) {
	request := identitytest.OrganizationMFASelfListRequest{Client: &http.Client{}, Origin: "private-origin", Session: new(identitytest.SessionFixture), Limit: 7, Cursor: "private-cursor"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.OrganizationMFASelfListRequest([REDACTED])" {
			t.Fatal("self-list formatting traversed borrowed custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("self-list request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("self-list request allowed implicit textual export")
	}
}

func organizationMFASelfListRequest(t *testing.T, handler http.Handler) identitytest.OrganizationMFASelfListRequest {
	t.Helper()
	// This real TLS protocol fixture proves cookie transport, not completed MFA.
	// The primary-owned Reference consumer proves native OTP session authority.
	base := inventoryRequest(t, handler)
	return identitytest.OrganizationMFASelfListRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, Limit: 1}
}

func assertOrganizationMFASelfListWire(t *testing.T, r *http.Request, limit uint16, cursor string, signedIn bool) {
	t.Helper()
	query := url.Values{"limit": {strconv.FormatUint(uint64(limit), 10)}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/organization/list" || r.URL.EscapedPath() != "/v1/organization/list" || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery || r.ProtoMajor != 1 {
		t.Error("self-list changed canonical query, route or bodyless HTTP/1 read")
	}
	for _, header := range []string{"Origin", "Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("self-list added authority or metadata outside the native read contract")
		}
	}
	if signedIn {
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
			t.Error("self-list lost the adopted original cookie or adopted a replacement")
		}
	} else if len(r.Header.Values("Cookie")) != 0 {
		t.Error("anonymous self-list borrowed ambient cookie authority")
	}
}
