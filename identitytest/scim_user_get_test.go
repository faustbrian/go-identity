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

func TestIdentitytestSCIMUserGetPreservesUnreadNativeResponse(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		body   string
		etag   string
	}{
		{"user", http.StatusOK, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"User-Original._~","meta":{"version":"\"native-version:7\""}}`, `"native-version:7"`},
		{"malformed native projection", http.StatusBadRequest, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidPath","detail":""}`, ""},
		{"unissued bearer", http.StatusUnauthorized, `{"status":"401","detail":""}`, ""},
		{"denied", http.StatusForbidden, `{"status":"403","detail":""}`, ""},
		{"missing", http.StatusNotFound, `{"status":"404","detail":""}`, ""},
		{"rate limited", http.StatusTooManyRequests, `{"status":"429","detail":""}`, ""},
		{"unavailable", http.StatusServiceUnavailable, `{"status":"503","detail":""}`, ""},
		{"redirect", http.StatusTemporaryRedirect, `{"native":"redirect"}`, ""},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			bearer := "scim1.original-connection.original-credential.original-secret"
			attributes := "userName,meta"
			if scenario.status == http.StatusBadRequest {
				attributes = "userName["
			}
			if scenario.status == http.StatusUnauthorized {
				bearer = "not-an-issued-managed-bearer"
			}
			request := scimUserGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertSCIMUserGet(t, r, bearer, "User-Original._~", attributes, "")
				w.Header().Set("Content-Type", "application/scim+json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Native-Outcome", "retained")
				w.Header().Set("Location", "https://foreign.invalid/private")
				if scenario.etag != "" {
					w.Header().Set("ETag", scenario.etag)
				}
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
				w.WriteHeader(scenario.status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, scenario.body)
				case <-r.Context().Done():
				}
			}))
			request.Bearer, request.Attributes = bearer, attributes
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("SCIM User Get invoked the caller's redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestSCIMUserGet(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("SCIM User Get read the unavailable native body before handoff", err)
			}
			defer response.Body.Close()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != scenario.body || response.StatusCode != scenario.status || response.Header.Get("ETag") != scenario.etag || response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("SCIM User Get changed native status, body, ETag or response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("SCIM User Get changed caller custody, repeated IO or followed a redirect")
			}
		})
	}
}

func TestIdentitytestSCIMUserGetPreservesOpaqueBearerAndExactSelectors(t *testing.T) {
	for _, scenario := range []struct {
		name, bearer, id, attributes, excluded string
	}{
		{"minimal opaque", "x", "u", "", ""},
		{"native token alphabet", "SCIM.original-._~+/==", "User-Original._~", "userName,meta", ""},
		{"maximum bearer and ID", strings.Repeat("B", 8192), strings.Repeat("U", 128), "", "userName"},
		{"case preserved", "scim1.Original.Connection.Secret", ".Search", "URN:Example:User:manager.displayName", "meta.location"},
		{"projection encoded once", "scim1.original.connection.secret", "u", "urn:example:User:displayName+literal%2F&excludedAttributes=other", "displayName,meta"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := scimUserGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertSCIMUserGet(t, r, scenario.bearer, scenario.id, scenario.attributes, scenario.excluded)
				w.WriteHeader(http.StatusBadRequest)
			}))
			request.Bearer, request.ResourceID = scenario.bearer, scenario.id
			request.Attributes, request.ExcludedAttributes = scenario.attributes, scenario.excluded
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			request.Client.Transport.(*http.Transport).Protocols = protocols
			for range 2 {
				response, err := identitytest.IdentitytestSCIMUserGet(t, t.Context(), request)
				if err != nil || response == nil || response.StatusCode != http.StatusBadRequest {
					t.Fatal("SCIM User Get normalized native input or replaced native rejection", err)
				}
				_ = response.Body.Close()
			}
			if calls.Load() != 2 {
				t.Fatal("SCIM User Get did not make exactly the two explicit reads")
			}
		})
	}
}

func TestIdentitytestSCIMUserGetRejectsMalformedInputsBeforeNetwork(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.SCIMUserGetRequest)
	}{
		{"missing ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "" }},
		{"oversized ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = strings.Repeat("u", 129) }},
		{"dot ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "." }},
		{"dot-dot ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = ".." }},
		{"reserved search ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = ".search" }},
		{"path ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "private/user" }},
		{"escaped ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "private%2Fuser" }},
		{"query ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "private?attributes=userName" }},
		{"fragment ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "private#user" }},
		{"space ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "private user" }},
		{"non-ASCII ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "privateÜ" }},
		{"invalid UTF-8 ID", func(r *identitytest.SCIMUserGetRequest) { r.ResourceID = "private\xff" }},
		{"missing bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "" }},
		{"prefixed bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"oversized bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = strings.Repeat("b", 8193) }},
		{"padding-only bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "==" }},
		{"interior padding bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "private=token" }},
		{"space bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "private token" }},
		{"newline bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "private\r\nAuthorization: other" }},
		{"comma bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "private,token" }},
		{"non-ASCII bearer", func(r *identitytest.SCIMUserGetRequest) { r.Bearer = "privateÜ" }},
		{"invalid projection UTF-8", func(r *identitytest.SCIMUserGetRequest) { r.Attributes = "private\xff" }},
		{"invalid exclusion UTF-8", func(r *identitytest.SCIMUserGetRequest) { r.ExcludedAttributes = "private\xff" }},
		{"oversized projection", func(r *identitytest.SCIMUserGetRequest) { r.Attributes = strings.Repeat("p", 8193) }},
		{"oversized exclusion", func(r *identitytest.SCIMUserGetRequest) { r.ExcludedAttributes = strings.Repeat("p", 8193) }},
		{"encoded URI overflow", func(r *identitytest.SCIMUserGetRequest) { r.Attributes = strings.Repeat("%", 3000) }},
		{"missing client", func(r *identitytest.SCIMUserGetRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.SCIMUserGetRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.SCIMUserGetRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"proxy", func(r *identitytest.SCIMUserGetRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"unverified TLS", func(r *identitytest.SCIMUserGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign TLS identity", func(r *identitytest.SCIMUserGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "private.invalid"
		}},
		{"HTTP2 opt-in", func(r *identitytest.SCIMUserGetRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"HTTP2 protocols", func(r *identitytest.SCIMUserGetRequest) {
			p := new(http.Protocols)
			p.SetHTTP1(true)
			p.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = p
		}},
		{"foreign origin", func(r *identitytest.SCIMUserGetRequest) { r.Origin = "https://private.invalid:443" }},
		{"HTTP origin", func(r *identitytest.SCIMUserGetRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.SCIMUserGetRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.SCIMUserGetRequest) { r.Origin += "?attributes=private" }},
		{"origin fragment", func(r *identitytest.SCIMUserGetRequest) { r.Origin += "#private" }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := scimUserGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestSCIMUserGet(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("SCIM User Get malformed input reached network or escaped redaction")
			}
		})
	}
}

func TestIdentitytestSCIMUserGetLifecycleAndResponseCleanup(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestSCIMUserGet(owner, context.Background(), identitytest.SCIMUserGetRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("SCIM User Get accepted an absent test owner")
		}
	}
	if response, err := identitytest.IdentitytestSCIMUserGet(t, nil, identitytest.SCIMUserGetRequest{}); response != nil || err == nil {
		t.Fatal("SCIM User Get accepted an absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestSCIMUserGet(t, ctx, identitytest.SCIMUserGetRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("SCIM User Get lost original cancellation")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if response, err := identitytest.IdentitytestSCIMUserGet(t, ctx, identitytest.SCIMUserGetRequest{}); response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("SCIM User Get lost an expired original deadline")
	}
	request := scimUserGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("caller owns response until test cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSCIMUserGet(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("SCIM User Get canceled caller-owned body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("SCIM User Get failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel SCIM User Get response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close SCIM User Get response")
	}
}

func TestIdentitytestSCIMUserGetHonorsEarlierDeadlines(t *testing.T) {
	for _, clientTimeout := range []bool{false, true} {
		t.Run(fmt.Sprint(clientTimeout), func(t *testing.T) {
			var calls atomic.Int32
			request := scimUserGetRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				calls.Add(1)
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
			started := time.Now()
			response, err := identitytest.IdentitytestSCIMUserGet(t, ctx, request)
			if response != nil || err == nil || time.Since(started) > 2*time.Second || calls.Load() > 1 || strings.Contains(err.Error(), request.Bearer) || strings.Contains(err.Error(), request.Origin) {
				t.Fatal("SCIM User Get exceeded an earlier deadline, retried or disclosed transport data")
			}
			if !clientTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("SCIM User Get replaced the original context deadline")
			}
			if clientTimeout {
				if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable {
					t.Fatal("SCIM User Get exposed a client transport deadline diagnostic")
				}
			}
		})
	}
}

func TestIdentitytestSCIMUserGetCancelsInFlightWithoutRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	request := scimUserGetRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cancel()
		<-r.Context().Done()
	}))
	response, err := identitytest.IdentitytestSCIMUserGet(t, ctx, request)
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("SCIM User Get lost in-flight cancellation or repeated the native request")
	}
}

func TestIdentitytestSCIMUserGetTransportFailureIsRedacted(t *testing.T) {
	request := scimUserGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise the transport failure boundary")
			return
		}
		_ = connection.Close()
	}))
	response, err := identitytest.IdentitytestSCIMUserGet(t, t.Context(), request)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || strings.Contains(err.Error(), request.Bearer) || strings.Contains(err.Error(), request.ResourceID) || strings.Contains(err.Error(), request.Origin) {
		t.Fatal("SCIM User Get leaked transport, bearer or selector custody")
	}
}

func TestIdentitytestSCIMUserGetRequestRedactsCustody(t *testing.T) {
	request := identitytest.SCIMUserGetRequest{Origin: "private-origin", Bearer: "private-bearer", ResourceID: "private-user", Attributes: "private-attributes", ExcludedAttributes: "private-exclusions"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprint(&request)} {
		if printed != "identitytest.SCIMUserGetRequest([REDACTED])" {
			t.Fatal("SCIM User Get formatting traversed borrowed custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 || strings.Contains(err.Error(), "private") {
		t.Fatal("SCIM User Get allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 || strings.Contains(err.Error(), "private") {
		t.Fatal("SCIM User Get allowed implicit textual export")
	}
}

func scimUserGetRequest(t testing.TB, handler http.Handler) identitytest.SCIMUserGetRequest {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	base := passwordLoginRequest(t, server)
	return identitytest.SCIMUserGetRequest{Client: base.Client, Origin: base.Origin, Bearer: "scim1.original-connection.original-credential.original-secret", ResourceID: "User-Original._~"}
}

func assertSCIMUserGet(t *testing.T, r *http.Request, bearer, id, attributes, excluded string) {
	t.Helper()
	query := url.Values{}
	if attributes != "" {
		query.Set("attributes", attributes)
	}
	if excluded != "" {
		query.Set("excludedAttributes", excluded)
	}
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.URL.Path != "/scim/v2/Users/"+id || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery {
		t.Error("SCIM User Get changed the canonical native path or exact projection scalars")
	}
	if values := r.Header.Values("Authorization"); len(values) != 1 || values[0] != "Bearer "+bearer {
		t.Error("SCIM User Get changed the original opaque bearer")
	}
	for _, name := range []string{"Cookie", "Origin", "X-CSRF-Token", "Proxy-Authorization", "Idempotency-Key", "Content-Type", "Content-Encoding", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range", "Forwarded", "X-Forwarded-Host", "X-Forwarded-For"} {
		if len(r.Header.Values(name)) != 0 {
			t.Error("SCIM User Get sent an unselected credential, conditional or authority header")
		}
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		t.Error("SCIM User Get did not preserve the bodyless trailer-free native envelope")
	}
}
