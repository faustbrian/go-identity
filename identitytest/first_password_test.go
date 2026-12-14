package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const firstPasswordSend = "AQEBAQEBAQEBAQEBAQEBAQ"

func TestIdentitytestFirstPasswordPreservesExactBearerWireAndNativeResponse(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 409, 429, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			payload := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/password/set" || r.URL.RawQuery != "" ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer ||
					len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Idempotency-Key") != "original-first-password" ||
					len(r.Header.Values("Idempotency-Key")) != 1 || len(r.Cookies()) != 0 || r.Header.Get("Origin") != "" ||
					r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("first password changed exact keyed bearer-only authority or native route")
				}
				var body map[string]string
				decoder := json.NewDecoder(r.Body)
				if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || len(body) != 3 ||
					body["sendCommandID"] != firstPasswordSend || body["code"] != `00A"\~` || body["newPassword"] != " synthetic\npässword🔒 " {
					t.Error("first password did not preserve the exact closed native Send, code and password tuple")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, payload)
			}))
			t.Cleanup(server.Close)
			request := firstPasswordRequest(t, server)
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy invoked"); return nil }
			response, err := identitytest.IdentitytestFirstPassword(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("first password did not return the original native response")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			if readErr != nil || string(body) != payload || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" ||
				response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 1 || response.Request.GetBody != nil ||
				response.Request.URL.String() != server.URL+"/v1/password/set" || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || calls.Load() != 1 ||
				request.Client.Transport != transport || request.Client.Jar != jar || request.Client.Timeout != 0 || jar.reads.Load() != 0 || jar.writes.Load() != 0 {
				t.Fatal("first password consumed, reconstructed or retried native response, accessed cookie custody or changed caller configuration")
			}
		})
	}
}

func TestIdentitytestFirstPasswordRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.FirstPasswordRequest)
	}{
		{"no client", func(r *identitytest.FirstPasswordRequest) { r.Client = nil }},
		{"no transport", func(r *identitytest.FirstPasswordRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.FirstPasswordRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.FirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"missing roots", func(r *identitytest.FirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *identitytest.FirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.FirstPasswordRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.FirstPasswordRequest) { r.Origin += "/" }},
		{"missing bearer", func(r *identitytest.FirstPasswordRequest) { r.Bearer = "" }},
		{"prefixed bearer", func(r *identitytest.FirstPasswordRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"padded bearer", func(r *identitytest.FirstPasswordRequest) { r.Bearer += "=" }},
		{"missing Send", func(r *identitytest.FirstPasswordRequest) { r.SendCommandID = "" }},
		{"zero Send", func(r *identitytest.FirstPasswordRequest) { r.SendCommandID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"padded Send", func(r *identitytest.FirstPasswordRequest) { r.SendCommandID += "=" }},
		{"missing code", func(r *identitytest.FirstPasswordRequest) { r.Code = "" }},
		{"short code", func(r *identitytest.FirstPasswordRequest) { r.Code = "123" }},
		{"long code", func(r *identitytest.FirstPasswordRequest) { r.Code = strings.Repeat("c", 129) }},
		{"whitespace code", func(r *identitytest.FirstPasswordRequest) { r.Code = "1234 " }},
		{"newline code", func(r *identitytest.FirstPasswordRequest) { r.Code = "1234\n" }},
		{"DEL code", func(r *identitytest.FirstPasswordRequest) { r.Code = "1234\x7f" }},
		{"Unicode code", func(r *identitytest.FirstPasswordRequest) { r.Code = "123ö" }},
		{"missing password", func(r *identitytest.FirstPasswordRequest) { r.NewPassword = "" }},
		{"large password", func(r *identitytest.FirstPasswordRequest) { r.NewPassword = strings.Repeat("p", 16385) }},
		{"invalid UTF8 password", func(r *identitytest.FirstPasswordRequest) { r.NewPassword = "private\xff" }},
		{"encoded password expansion", func(r *identitytest.FirstPasswordRequest) { r.NewPassword = strings.Repeat("\x00", 3000) }},
		{"encoded code/body overflow", func(r *identitytest.FirstPasswordRequest) {
			r.Code = strings.Repeat(`\`, 128)
			r.NewPassword = strings.Repeat("p", 16200)
		}},
		{"missing key", func(r *identitytest.FirstPasswordRequest) { r.RequestKey = "" }},
		{"long key", func(r *identitytest.FirstPasswordRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"unsafe key", func(r *identitytest.FirstPasswordRequest) { r.RequestKey = "private,key" }},
		{"forced HTTP2", func(r *identitytest.FirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"HTTP2 protocols", func(r *identitytest.FirstPasswordRequest) {
			p := new(http.Protocols)
			p.SetHTTP1(true)
			p.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = p
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := firstPasswordRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestFirstPassword(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid first-password request was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid first-password request reached the network")
	}
}

func TestIdentitytestFirstPasswordPreservesMaximumExactRequestAndExplicitRepeat(t *testing.T) {
	var calls atomic.Int32
	var expectedPassword string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		var fields map[string]string
		if err != nil || len(body) != 16384 || json.Unmarshal(body, &fields) != nil || fields["newPassword"] != expectedPassword || fields["code"] != strings.Repeat(`\`, 128) || r.Header.Get("Idempotency-Key") != strings.Repeat("k", 256) {
			t.Error("first password changed a maximum native original request")
		}
		w.WriteHeader(http.StatusConflict)
	}))
	t.Cleanup(server.Close)
	request := firstPasswordRequest(t, server)
	request.Code, request.NewPassword, request.RequestKey = strings.Repeat(`\`, 128), "", strings.Repeat("k", 256)
	empty, _ := json.Marshal(map[string]string{"sendCommandID": request.SendCommandID, "code": request.Code, "newPassword": ""})
	expectedPassword = strings.Repeat("p", 16384-len(empty))
	request.NewPassword = expectedPassword
	original := request.Client.Transport.(*http.Transport)
	tlsConfig, http2, protocols := original.TLSClientConfig, original.HTTP2, original.Protocols
	nextProtos := slices.Clone(tlsConfig.NextProtos)
	for range 2 {
		response, err := identitytest.IdentitytestFirstPassword(t, t.Context(), request)
		if err != nil || response == nil || response.StatusCode != http.StatusConflict {
			t.Fatal("first password preempted native maximum input/refusal")
		}
		_ = response.Body.Close()
		if original.TLSClientConfig != tlsConfig || original.HTTP2 != http2 || original.Protocols != protocols || original.TLSNextProto != nil || original.ForceAttemptHTTP2 || !slices.Equal(tlsConfig.NextProtos, nextProtos) {
			t.Fatal("first password initialized or changed original transport on repeat")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("first password did not preserve exactly two caller-selected original submissions")
	}
}

func TestIdentitytestFirstPasswordDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain first-password request")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestFirstPassword(t, t.Context(), firstPasswordRequest(t, server))
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "password") {
		t.Fatal("uncertain first-password request was retried or disclosed original custody")
	}
}

func TestIdentitytestFirstPasswordRequiresLifetimeOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestFirstPassword(owner, context.Background(), identitytest.FirstPasswordRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("first password accepted absent owner")
		}
	}
	if response, err := identitytest.IdentitytestFirstPassword(t, nil, identitytest.FirstPasswordRequest{}); err == nil || response != nil {
		t.Fatal("first password accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestFirstPassword(t, ctx, identitytest.FirstPasswordRequest{}); !errors.Is(err, context.Canceled) || response != nil {
		t.Fatal("first password lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestFirstPassword(t, t.Context(), firstPasswordRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("first password consumed or canceled body before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("owner cleanup did not cancel first-password response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("owner cleanup did not close first-password response")
	}
	for _, clientBound := range []bool{false, true} {
		request := firstPasswordRequest(t, server)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		if clientBound {
			cancel()
			ctx = t.Context()
			request.Client.Timeout = time.Second
		}
		response, err := identitytest.IdentitytestFirstPassword(t, ctx, request)
		if err != nil || response == nil {
			cancel()
			t.Fatal("first password did not return unread native response")
		}
		_, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		cancel()
		if !errors.Is(readErr, context.DeadlineExceeded) {
			t.Fatal("earlier caller deadline did not bound first-password response reads")
		}
	}
}

func TestFirstPasswordRequestWithholdsFormattingAndSerialization(t *testing.T) {
	request := identitytest.FirstPasswordRequest{Origin: "private", Bearer: "private", SendCommandID: "private", Code: "private", NewPassword: "private", RequestKey: "private"}
	for _, value := range []any{request, &request} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private") {
				t.Fatal("first-password request leaked original custody through formatting")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("first-password request implicitly serialized")
		}
		if wire, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil || len(wire) != 0 {
			t.Fatal("first-password request implicitly serialized as text")
		}
	}
}

func firstPasswordRequest(t testing.TB, server *httptest.Server) identitytest.FirstPasswordRequest {
	t.Helper()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	return identitytest.FirstPasswordRequest{Client: &client, Origin: server.URL, Bearer: organizationCreateBearer, SendCommandID: firstPasswordSend, Code: `00A"\~`, NewPassword: " synthetic\npässword🔒 ", RequestKey: "original-first-password"}
}
