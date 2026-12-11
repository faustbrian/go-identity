package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestEmailAddressGetPreservesNativeSelection(t *testing.T) {
	for _, address := range []string{"01ARZ3NDEKTSV4RRFFQ69G5FAV", "address/Ü+?&=original", strings.Repeat("é", 64)} {
		t.Run(fmt.Sprint(len(address)), func(t *testing.T) {
			var calls atomic.Int32
			request := emailAddressRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertEmailAddressRead(t, r)
				query := r.URL.Query()
				if r.URL.Path != "/v1/email/address-get" || len(query) != 1 || len(query["addressID"]) != 1 || query.Get("addressID") != address || r.URL.RawQuery != "addressID="+url.QueryEscape(address) {
					t.Error("get changed the exact native address selection")
				}
				_, _ = io.WriteString(w, `{"address":{"identifierID":"original","verified":false}}`)
			}))
			response, err := identitytest.IdentitytestEmailAddressGet(t, t.Context(), identitytest.EmailAddressGetRequest{Client: request.Client, Origin: request.Origin, Session: request.Session, AddressID: address})
			if err != nil || response == nil {
				t.Fatal("native self address get failed", err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(body) != `{"address":{"identifierID":"original","verified":false}}` || calls.Load() != 1 {
				t.Fatal("get consumed or reconstructed the native response")
			}
		})
	}
}

func TestIdentitytestEmailAddressListPreservesNativeOptionalPage(t *testing.T) {
	for _, test := range []struct {
		name   string
		limit  uint32
		cursor string
	}{
		{name: "native defaults"},
		{name: "minimum limit", limit: 1},
		{name: "opaque continuation", cursor: "native/Ü+?&= original\x00\xff"},
		{name: "maximum native shape", limit: 100, cursor: strings.Repeat("é", 256)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			request := emailAddressRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertEmailAddressRead(t, r)
				want := make(url.Values)
				if test.limit != 0 {
					want.Set("limit", fmt.Sprint(test.limit))
				}
				if test.cursor != "" {
					want.Set("cursor", test.cursor)
				}
				if r.URL.Path != "/v1/email/address-list" || r.URL.RawQuery != want.Encode() || r.URL.Query().Get("cursor") != test.cursor || r.URL.ForceQuery {
					t.Error("list changed omission, optional native bounds or opaque cursor bytes")
				}
				_, _ = io.WriteString(w, `{"addresses":[],"nextCursor":"native-next-page"}`)
			}))
			request.Limit, request.Cursor = test.limit, test.cursor
			response, err := identitytest.IdentitytestEmailAddressList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("native self address page failed", err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(body) != `{"addresses":[],"nextCursor":"native-next-page"}` || calls.Load() != 1 || request.Limit != test.limit || request.Cursor != test.cursor {
				t.Fatal("list consumed a continuation or changed the original page")
			}
		})
	}
}

func TestIdentitytestEmailAddressReadReturnsUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 429, 503, 307, 308} {
		for _, get := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/get=%t", status, get), func(t *testing.T) {
				release := make(chan struct{})
				var calls atomic.Int32
				const body = `{"native":"unparsed self result"}`
				request := emailAddressRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					assertEmailAddressRead(t, r)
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
				request.Client.Jar = ambient
				originalTransport, originalJar := request.Client.Transport, request.Client.Jar
				request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				response, err := callEmailAddressRead(t, ctx, request, get)
				close(release)
				if err != nil || response == nil {
					t.Fatal("helper consumed unavailable native response before returning", err)
				}
				deadline, bounded := response.Request.Context().Deadline()
				wantDeadline, _ := ctx.Deadline()
				got, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(got) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("helper consumed, reconstructed or reclassified native response custody")
				}
				if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
					t.Fatal("helper followed a redirect or changed caller-owned client custody")
				}
				// A second independent read must still carry the original cookie,
				// not the previous response's replacement or ambient browser state.
				response, err = callEmailAddressRead(t, ctx, request, get)
				if err != nil || response == nil {
					t.Fatal("second independent read lost original cookie custody", err)
				}
				_ = response.Body.Close()
			})
		}
	}
}

func TestIdentitytestEmailAddressReadRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, get := range []bool{false, true} {
		for _, test := range []struct {
			name   string
			change func(*identitytest.EmailAddressListRequest)
		}{
			{"unadopted session", func(r *identitytest.EmailAddressListRequest) { r.Session = new(identitytest.SessionFixture) }},
			{"foreign cookie origin", func(r *identitytest.EmailAddressListRequest) { r.Origin = "https://127.0.0.1:1" }},
			{"foreign host", func(r *identitytest.EmailAddressListRequest) { r.Origin = "https://private.invalid:443" }},
			{"HTTP origin", func(r *identitytest.EmailAddressListRequest) {
				r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
			}},
			{"origin path", func(r *identitytest.EmailAddressListRequest) { r.Origin += "/" }},
			{"origin query", func(r *identitytest.EmailAddressListRequest) { r.Origin += "?targetSubjectID=other" }},
			{"no client", func(r *identitytest.EmailAddressListRequest) { r.Client = nil }},
			{"unverified TLS", func(r *identitytest.EmailAddressListRequest) {
				r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
			}},
			{"ambient proxy", func(r *identitytest.EmailAddressListRequest) {
				r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
			}},
		} {
			t.Run(fmt.Sprintf("%s/get=%t", test.name, get), func(t *testing.T) {
				var calls atomic.Int32
				request := emailAddressRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
				test.change(&request)
				response, err := callEmailAddressRead(t, t.Context(), request, get)
				if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
					t.Fatal("invalid read reached the network or returned a response")
				}
			})
		}
	}
	request := emailAddressRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("invalid native query reached network") }))
	for _, address := range []string{"", " leading", "trailing ", "control\x7f", "invalid\xff", strings.Repeat("é", 65)} {
		response, err := identitytest.IdentitytestEmailAddressGet(t, t.Context(), identitytest.EmailAddressGetRequest{Client: request.Client, Origin: request.Origin, Session: request.Session, AddressID: address})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("invalid native addressID was accepted")
		}
	}
	for _, change := range []func(*identitytest.EmailAddressListRequest){
		func(r *identitytest.EmailAddressListRequest) { r.Limit = 101 },
		func(r *identitytest.EmailAddressListRequest) { r.Limit = ^uint32(0) },
		func(r *identitytest.EmailAddressListRequest) { r.Cursor = strings.Repeat("x", 513) },
	} {
		invalidRequest := request
		change(&invalidRequest)
		response, err := identitytest.IdentitytestEmailAddressList(t, t.Context(), invalidRequest)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("invalid native page bound was accepted")
		}
	}
}

func TestIdentitytestEmailAddressReadLifetimeAndCancellation(t *testing.T) {
	for _, get := range []bool{false, true} {
		t.Run(fmt.Sprint(get), func(t *testing.T) {
			for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
				response, err := callEmailAddressRead(owner, context.Background(), identitytest.EmailAddressListRequest{}, get)
				if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
					t.Fatal("read accepted absent lifecycle owner")
				}
			}
			if response, err := callEmailAddressRead(t, nil, identitytest.EmailAddressListRequest{}, get); response != nil || err == nil {
				t.Fatal("read accepted absent context")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if response, err := callEmailAddressRead(t, ctx, identitytest.EmailAddressListRequest{}, get); response != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("read lost original cancellation")
			}
			ctx, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer stop()
			if response, err := callEmailAddressRead(t, ctx, identitytest.EmailAddressListRequest{}, get); response != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("read lost original expired deadline")
			}
			var expired identitytest.EmailAddressListRequest
			t.Run("fixture lifetime", func(t *testing.T) {
				expired = emailAddressRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("expired fixture reached network") }))
			})
			if response, err := callEmailAddressRead(t, t.Context(), expired, get); response != nil || err == nil {
				t.Fatal("read accepted a cleaned-up original fixture")
			}
			request := emailAddressRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			var response *http.Response
			t.Run("response lifetime", func(t *testing.T) {
				var err error
				response, err = callEmailAddressRead(t, context.Background(), request, get)
				if err != nil || response == nil || response.Request.Context().Err() != nil {
					t.Fatal("read canceled caller-owned body before handoff", err)
				}
				deadline, bounded := response.Request.Context().Deadline()
				if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
					t.Fatal("read failed to bound response IO")
				}
			})
			if response == nil || response.Request.Context().Err() == nil {
				t.Fatal("test cleanup did not cancel response IO")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("test cleanup did not close the response")
			}
		})
	}
}

func TestIdentitytestEmailAddressReadAnonymousNativeDenial(t *testing.T) {
	for _, get := range []bool{false, true} {
		request := emailAddressRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				t.Error("anonymous probe borrowed ambient credentials")
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"denied"}`)
		}))
		request.Session = nil
		response, err := callEmailAddressRead(t, t.Context(), request, get)
		if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
			t.Fatal("read reclassified anonymous native denial", err)
		}
		_ = response.Body.Close()
	}
}

func TestIdentitytestEmailAddressReadHonorsInFlightCancellationAndClientTimeout(t *testing.T) {
	for _, get := range []bool{false, true} {
		for _, clientTimeout := range []bool{false, true} {
			t.Run(fmt.Sprintf("get=%t/client-timeout=%t", get, clientTimeout), func(t *testing.T) {
				request := emailAddressRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					<-r.Context().Done()
				}))
				ctx := t.Context()
				if clientTimeout {
					request.Client.Timeout = 50 * time.Millisecond
				} else {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
					defer cancel()
				}
				response, err := callEmailAddressRead(t, ctx, request, get)
				if response != nil || err == nil {
					t.Fatal("read ignored bounded in-flight cancellation")
				}
				if clientTimeout {
					if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || request.Client.Timeout != 50*time.Millisecond {
						t.Fatal("read changed the earlier caller client timeout or exposed its transport error")
					}
				} else if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("read lost original in-flight context deadline")
				}
			})
		}
	}
}

func TestIdentitytestEmailAddressReadTransportFailureIsScoped(t *testing.T) {
	for _, get := range []bool{false, true} {
		var calls atomic.Int32
		request := emailAddressRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			connection, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error("could not exercise failed native read")
				return
			}
			_ = connection.Close()
		}))
		response, err := callEmailAddressRead(t, t.Context(), request, get)
		if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 || strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") {
			t.Fatal("read repeated failed IO or disclosed private transport details")
		}
	}
}

func TestEmailAddressReadRequestsRedactCustody(t *testing.T) {
	for _, request := range []interface {
		MarshalText() ([]byte, error)
	}{
		identitytest.EmailAddressGetRequest{Origin: "private-origin", AddressID: "private-address"},
		identitytest.EmailAddressListRequest{Origin: "private-origin", Cursor: "private-cursor"},
	} {
		for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
			if strings.Contains(printed, "private") {
				t.Fatal("request formatting disclosed session or selection")
			}
		}
		if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("request allowed implicit JSON export")
		}
		if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("request allowed implicit textual export")
		}
	}
}

func emailAddressRequest(t *testing.T, handler http.Handler) identitytest.EmailAddressListRequest {
	t.Helper()
	// This protocol fixture proves cookie transport, not Reference authentication.
	// The primary-owned Reference consumer supplies actual committed signin.
	base := inventoryRequest(t, handler)
	return identitytest.EmailAddressListRequest{Client: base.Client, Origin: base.Origin, Session: base.Session}
}

func callEmailAddressRead(owner testing.TB, ctx context.Context, request identitytest.EmailAddressListRequest, get bool) (*http.Response, error) {
	if get {
		return identitytest.IdentitytestEmailAddressGet(owner, ctx, identitytest.EmailAddressGetRequest{Client: request.Client, Origin: request.Origin, Session: request.Session, AddressID: "original-address"})
	}
	return identitytest.IdentitytestEmailAddressList(owner, ctx, request)
}

func assertEmailAddressRead(t *testing.T, r *http.Request) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Method != http.MethodGet || r.Header.Get("Origin") != "https://"+r.Host {
		t.Error("read changed the exact-origin bodyless GET")
	}
	cookie, err := r.Cookie("__Host-identity")
	if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
		t.Error("read lost the original isolated cookie or adopted a replacement")
	}
	for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("read added alternate authority or mutation metadata")
		}
	}
}
