package identitytest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const cookieLabelTestProof = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestIdentitytestSessionCookieLabelSendsExactSetClearAndExplicitRetry(t *testing.T) {
	for _, label := range []string{"Work laptop <display>", "", strings.Repeat("é", 64)} {
		t.Run(fmt.Sprint(len(label)), func(t *testing.T) {
			origin, _ := url.Parse("https://127.0.0.1:8443")
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal("could not create isolated label jar")
			}
			jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-label-original", Path: "/", Secure: true, HttpOnly: true}})
			request := cookieLabelTestRequest()
			request.DeviceLabel = label
			var calls int
			var originalBody string
			bodies := make([]*cookieLabelTestBody, 0, 2)
			client := &http.Client{Jar: jar, Transport: cookieLabelTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				wire, readErr := io.ReadAll(r.Body)
				if readErr != nil || r.Method != http.MethodPost || r.URL.String() != origin.String()+"/v1/session/update" || r.GetBody != nil || r.ContentLength != int64(len(wire)) {
					t.Error("label request changed the bounded native POST or made it replayable")
				}
				var fields map[string]json.RawMessage
				var got struct {
					SessionID       string `json:"sessionID"`
					ExpectedVersion uint64 `json:"expectedVersion"`
					DeviceLabel     string `json:"deviceLabel"`
				}
				if json.Unmarshal(wire, &fields) != nil || json.Unmarshal(wire, &got) != nil || len(fields) != 3 || fields["deviceLabel"] == nil || got.SessionID != request.SessionID || got.ExpectedVersion != 7 || got.DeviceLabel != label {
					t.Error("label request changed original intent or omitted explicit clear")
				}
				if calls == 1 {
					originalBody = string(wire)
				} else if string(wire) != originalBody {
					t.Error("explicit retry rebuilt intent from a newer session version")
				}
				if r.Header.Get("Origin") != origin.String() || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != request.CSRF || r.Header.Get("Idempotency-Key") != request.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("label request changed caller-supplied proof, key or origin")
				}
				cookie, cookieErr := r.Cookie("__Host-identity")
				if cookieErr != nil || cookie.Value != "synthetic-label-original" || len(r.Cookies()) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("label request replaced original cookie custody or added authority")
				}
				body := &cookieLabelTestBody{Reader: strings.NewReader(`{"commitOutcome":"committed"}`)}
				bodies = append(bodies, body)
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"X-Csrf-Token": {"synthetic-replacement-proof"}}, Body: body, Request: r}, nil
			})}
			for range 2 {
				body, err := sessionCookieLabelBody(request)
				if err != nil {
					t.Fatal("valid native label intent was rejected")
				}
				response, err := sendSessionCookieLabel(t, t.Context(), client, origin, request, body)
				if err != nil || response == nil || response.Header.Get("X-CSRF-Token") != "synthetic-replacement-proof" || bodies[len(bodies)-1].reads != 0 || bodies[len(bodies)-1].closes != 0 {
					t.Fatal("label helper consumed, transformed or prematurely closed native response")
				}
				_ = response.Body.Close()
				// Only the caller selects a current proof. Original intent and key stay fixed.
				request.CSRF = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
			}
			if calls != 2 || client.Jar != jar || len(jar.Cookies(origin)) != 1 {
				t.Fatal("label helper retried automatically or changed original jar custody")
			}
		})
	}
}

func TestIdentitytestSessionCookieLabelPreservesNativeResponses(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			var redirects int
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/other")
				w.Header().Set("X-CSRF-Token", "synthetic-replacement-proof")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"synthetic-native-result"}`)
			}))
			t.Cleanup(server.Close)
			request := cookieLabelServerRequest(t, server)
			request.Client.Timeout = time.Second
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			response, err := IdentitytestSessionCookieLabel(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("X-CSRF-Token") != "synthetic-replacement-proof" || response.Request.Context().Err() != nil {
				t.Fatal("label helper interpreted native denial, redirect or fresh proof")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"error":"synthetic-native-result"}` || calls.Load() != 1 || redirects != 0 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != time.Second {
				t.Fatal("label helper consumed native body, followed redirect or mutated caller configuration")
			}
		})
	}
}

func TestIdentitytestSessionCookieLabelRejectsInvalidInputBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*SessionCookieLabelRequest)
	}{
		{"no client", func(r *SessionCookieLabelRequest) { r.Client = nil }},
		{"no jar", func(r *SessionCookieLabelRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *SessionCookieLabelRequest) { var j *cookiejar.Jar; r.Client.Jar = j }},
		{"no transport", func(r *SessionCookieLabelRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *SessionCookieLabelRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *SessionCookieLabelRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{"foreign origin", func(r *SessionCookieLabelRequest) { r.Origin = "https://example.invalid:8443" }},
		{"origin path", func(r *SessionCookieLabelRequest) { r.Origin += "/" }},
		{"no proof", func(r *SessionCookieLabelRequest) { r.CSRF = "" }},
		{"invalid proof", func(r *SessionCookieLabelRequest) { r.CSRF = "synthetic-private-invalid" }},
		{"no key", func(r *SessionCookieLabelRequest) { r.RequestKey = "" }},
		{"short key", func(r *SessionCookieLabelRequest) { r.RequestKey = strings.Repeat("a", 15) }},
		{"long key", func(r *SessionCookieLabelRequest) { r.RequestKey = strings.Repeat("a", 129) }},
		{"invalid key", func(r *SessionCookieLabelRequest) { r.RequestKey = "synthetic private key" }},
		{"no session", func(r *SessionCookieLabelRequest) { r.SessionID = "" }},
		{"long session", func(r *SessionCookieLabelRequest) { r.SessionID = strings.Repeat("s", 129) }},
		{"session whitespace", func(r *SessionCookieLabelRequest) { r.SessionID = "session id" }},
		{"session nonASCII", func(r *SessionCookieLabelRequest) { r.SessionID = "session-é" }},
		{"zero version", func(r *SessionCookieLabelRequest) { r.ExpectedVersion = 0 }},
		{"overflow version", func(r *SessionCookieLabelRequest) { r.ExpectedVersion = ^uint64(0) }},
		{"long label", func(r *SessionCookieLabelRequest) { r.DeviceLabel = strings.Repeat("a", 129) }},
		{"invalid UTF8 label", func(r *SessionCookieLabelRequest) { r.DeviceLabel = string([]byte{0xff}) }},
		{"control label", func(r *SessionCookieLabelRequest) { r.DeviceLabel = "work\u0085laptop" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := cookieLabelTestRequest()
			test.change(&request)
			response, err := IdentitytestSessionCookieLabel(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") {
				t.Fatal("invalid label input reached IO or disclosed custody")
			}
		})
	}
}

func TestIdentitytestSessionCookieLabelRequiresTestAndContextOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestSessionCookieLabel(owner, t.Context(), cookieLabelTestRequest())
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("label helper accepted absent test ownership")
		}
	}
	response, err := IdentitytestSessionCookieLabel(t, nil, cookieLabelTestRequest())
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("label helper accepted absent context ownership")
	}
	for _, deadline := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		want := context.Canceled
		if deadline {
			cancel()
			ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			want = context.DeadlineExceeded
		}
		cancel()
		response, err := IdentitytestSessionCookieLabel(t, ctx, cookieLabelTestRequest())
		if response != nil || !errors.Is(err, want) {
			t.Fatal("label helper lost original context failure")
		}
	}
}

func TestIdentitytestSessionCookieLabelResponseCleanupAndDeadline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("test lifetime", func(t *testing.T) {
		request := cookieLabelServerRequest(t, server)
		var err error
		response, err = IdentitytestSessionCookieLabel(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("label response lifetime ended before caller access")
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("label response lost shared IO bound")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel label response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close label response")
	}
	t.Run("earlier deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		response, err := IdentitytestSessionCookieLabel(t, ctx, cookieLabelServerRequest(t, server))
		if err != nil {
			t.Fatal("bounded label request did not return headers")
		}
		defer response.Body.Close()
		want, _ := ctx.Deadline()
		got, ok := response.Request.Context().Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("label helper extended caller deadline")
		}
	})
}

func TestIdentitytestSessionCookieLabelSanitizesUncertainIOWithoutRetry(t *testing.T) {
	var calls int
	client := &http.Client{Transport: cookieLabelTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	origin, _ := url.Parse("https://127.0.0.1:8443")
	request := cookieLabelTestRequest()
	body, err := sessionCookieLabelBody(request)
	if err != nil {
		t.Fatal("could not encode valid label input")
	}
	response, err := sendSessionCookieLabel(t, t.Context(), client, origin, request, body)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
		t.Fatal("uncertain label IO was replayed, accepted or disclosed")
	}
}

func TestIdentitytestSessionCookieLabelRequestRedactsCustody(t *testing.T) {
	request := SessionCookieLabelRequest{Origin: "synthetic-private-origin", CSRF: "synthetic-private-proof", RequestKey: "synthetic-private-key", SessionID: "synthetic-private-session", DeviceLabel: "synthetic-private-label"}
	for _, value := range []any{request, &request} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") {
				t.Fatal("label formatting disclosed borrowed custody")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("label JSON export disclosed borrowed custody")
		}
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("label text export disclosed borrowed custody")
	}
}

func cookieLabelTestRequest() SessionCookieLabelRequest {
	jar, _ := cookiejar.New(nil)
	return SessionCookieLabelRequest{Client: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}, Origin: "https://127.0.0.1:8443", CSRF: cookieLabelTestProof, RequestKey: "m39-cookie-label-original", SessionID: "original-session", ExpectedVersion: 7, DeviceLabel: "Work laptop"}
}

func cookieLabelServerRequest(t testing.TB, server *httptest.Server) SessionCookieLabelRequest {
	t.Helper()
	request := cookieLabelTestRequest()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	client.Jar = request.Client.Jar
	request.Client, request.Origin = &client, server.URL
	return request
}

type cookieLabelTestTransport func(*http.Request) (*http.Response, error)

func (f cookieLabelTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type cookieLabelTestBody struct {
	io.Reader
	reads, closes int
}

func (b *cookieLabelTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *cookieLabelTestBody) Close() error               { b.closes++; return nil }
