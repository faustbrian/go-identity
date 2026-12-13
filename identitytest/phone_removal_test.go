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
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestPhoneRemovalSendsOriginalIntentAndReturnsUnreadResponse(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			input := phoneRemovalTestRequest()
			input.ExpectedIdentifierVersion = 9007199254740993
			input.ExpectedVerificationVersion = ^uint64(0) - 1
			origin, _ := url.Parse(input.Origin)
			input.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-original-cookie", Path: "/", Secure: true, HttpOnly: true}})
			body := &phoneRemovalTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
			var calls int
			var native *http.Response
			client := &http.Client{Jar: input.Client.Jar, Transport: phoneRemovalTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				wire, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.URL.String() != input.Origin+"/v1/phone/remove" || r.GetBody != nil || r.ContentLength != int64(len(wire)) {
					t.Error("phone removal changed the native POST or made it replayable")
				}
				var got map[string]string
				want := map[string]string{"number": input.Number, "identifierID": input.IdentifierID, "proofID": input.ProofID, "expectedIdentifierVersion": "9007199254740993", "expectedVerificationVersion": "18446744073709551614", "reason": input.Reason}
				if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) {
					t.Error("phone removal changed immutable intent or added unsupported fields")
				}
				if r.Header.Get("Origin") != input.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || r.Header.Get("Idempotency-Key") != input.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("phone removal changed original headers")
				}
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != "synthetic-original-cookie" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("phone removal changed original jar custody or added authority")
				}
				native = &http.Response{StatusCode: status, Header: http.Header{"Retry-After": {"1"}}, Body: body, Request: r}
				return native, nil
			})}
			wire, err := phoneRemovalBody(input)
			if err != nil {
				t.Fatal("valid phone-removal intent rejected")
			}
			response, err := sendPhoneRemoval(t, t.Context(), client, origin, input, wire)
			if err != nil || response != native || body.reads != 0 || body.closes != 0 || calls != 1 || client.Jar != input.Client.Jar {
				t.Fatal("phone removal consumed, replaced or interpreted the native response")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestPhoneRemovalPreservesNativeResponsesAndClientCustody(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/other")
				w.Header().Set("Set-Cookie", "native-result=value; Path=/; Secure")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"synthetic-native-result"}`)
			}))
			t.Cleanup(server.Close)
			input := phoneRemovalServerRequest(t, server)
			var redirects int
			input.Client.Timeout = time.Second
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := input.Client.Transport, input.Client.Jar
			response, err := IdentitytestPhoneRemoval(t, t.Context(), input)
			if err != nil || response == nil || response.StatusCode != status || response.Request.Context().Err() != nil {
				t.Fatal("phone removal interpreted native outcome or ended response lifetime early")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			origin, _ := url.Parse(input.Origin)
			cookies := originalJar.Cookies(origin)
			if readErr != nil || string(body) != `{"error":"synthetic-native-result"}` || calls.Load() != 1 || redirects != 0 || input.Client.Transport != originalTransport || input.Client.Jar != originalJar || input.Client.Timeout != time.Second || len(cookies) != 1 || cookies[0].Name != "native-result" {
				t.Fatal("phone removal consumed response, followed redirects or changed borrowed custody")
			}
		})
	}
}

func TestIdentitytestPhoneRemovalRejectsInvalidShapeBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(204) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*PhoneRemovalRequest)
	}{
		{"no client", func(r *PhoneRemovalRequest) { r.Client = nil }},
		{"no jar", func(r *PhoneRemovalRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *PhoneRemovalRequest) { var jar *cookiejar.Jar; r.Client.Jar = jar }},
		{"no transport", func(r *PhoneRemovalRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *PhoneRemovalRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *PhoneRemovalRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{"foreign origin", func(r *PhoneRemovalRequest) { r.Origin = "https://example.invalid:8443" }},
		{"origin path", func(r *PhoneRemovalRequest) { r.Origin += "/" }},
		{"no CSRF", func(r *PhoneRemovalRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *PhoneRemovalRequest) { r.CSRF = "synthetic-private-CSRF" }},
		{"no key", func(r *PhoneRemovalRequest) { r.RequestKey = "" }},
		{"long key", func(r *PhoneRemovalRequest) { r.RequestKey = strings.Repeat("a", 257) }},
		{"invalid key", func(r *PhoneRemovalRequest) { r.RequestKey = "synthetic private key" }},
		{"no proof", func(r *PhoneRemovalRequest) { r.ProofID = "" }},
		{"invalid proof", func(r *PhoneRemovalRequest) { r.ProofID = "synthetic-private-proof" }},
		{"noncanonical proof", func(r *PhoneRemovalRequest) { r.ProofID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"no identifier", func(r *PhoneRemovalRequest) { r.IdentifierID = "" }},
		{"long identifier", func(r *PhoneRemovalRequest) { r.IdentifierID = strings.Repeat("a", 129) }},
		{"control identifier", func(r *PhoneRemovalRequest) { r.IdentifierID = "original\nidentifier" }},
		{"invalid UTF8 identifier", func(r *PhoneRemovalRequest) { r.IdentifierID = string([]byte{0xff}) }},
		{"zero identifier version", func(r *PhoneRemovalRequest) { r.ExpectedIdentifierVersion = 0 }},
		{"overflow identifier version", func(r *PhoneRemovalRequest) { r.ExpectedIdentifierVersion = ^uint64(0) }},
		{"zero verification version", func(r *PhoneRemovalRequest) { r.ExpectedVerificationVersion = 0 }},
		{"overflow verification version", func(r *PhoneRemovalRequest) { r.ExpectedVerificationVersion = ^uint64(0) }},
		{"no number", func(r *PhoneRemovalRequest) { r.Number = "" }},
		{"long number", func(r *PhoneRemovalRequest) { r.Number = strings.Repeat("1", 129) }},
		{"whitespace number", func(r *PhoneRemovalRequest) { r.Number = " +12025550123" }},
		{"unicode number", func(r *PhoneRemovalRequest) { r.Number = "+１２" }},
		{"bare plus", func(r *PhoneRemovalRequest) { r.Number = "+" }},
		{"international leading zero", func(r *PhoneRemovalRequest) { r.Number = "+012025550123" }},
		{"long international number", func(r *PhoneRemovalRequest) { r.Number = "+" + strings.Repeat("1", 16) }},
		{"no reason", func(r *PhoneRemovalRequest) { r.Reason = "" }},
		{"long reason", func(r *PhoneRemovalRequest) { r.Reason = strings.Repeat("a", 65) }},
		{"uppercase reason", func(r *PhoneRemovalRequest) { r.Reason = "User-requested" }},
		{"numeric reason prefix", func(r *PhoneRemovalRequest) { r.Reason = "1-requested" }},
		{"whitespace reason", func(r *PhoneRemovalRequest) { r.Reason = "user requested" }},
		{"unicode reason", func(r *PhoneRemovalRequest) { r.Reason = "rémoval" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := phoneRemovalServerRequest(t, server)
			test.change(&input)
			response, err := IdentitytestPhoneRemoval(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") || calls.Load() != 0 {
				t.Fatal("invalid phone-removal shape reached network or disclosed custody")
			}
		})
	}
}

func TestIdentitytestPhoneRemovalPreservesNativeStructuralBounds(t *testing.T) {
	for _, number := range []string{"2025550123", "+12025550123", strings.Repeat("1", 128)} {
		input := phoneRemovalTestRequest()
		input.Number, input.Reason, input.RequestKey = number, strings.Repeat("a", 64), strings.Repeat("k", 256)
		input.ExpectedIdentifierVersion, input.ExpectedVerificationVersion = 1, 1
		wire, err := phoneRemovalBody(input)
		var body map[string]string
		if err != nil || json.Unmarshal(wire, &body) != nil || body["number"] != number || body["reason"] != input.Reason || body["expectedIdentifierVersion"] != "1" || body["expectedVerificationVersion"] != "1" {
			t.Fatal("phone removal normalized input or rejected native structure before server policy")
		}
	}
}

func TestIdentitytestPhoneRemovalRequiresTestAndContextOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestPhoneRemoval(owner, t.Context(), phoneRemovalTestRequest())
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("phone removal accepted absent test ownership")
		}
	}
	response, err := IdentitytestPhoneRemoval(t, nil, phoneRemovalTestRequest())
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("phone removal accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err = IdentitytestPhoneRemoval(t, ctx, phoneRemovalTestRequest())
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("phone removal lost caller cancellation")
	}
}

func TestIdentitytestPhoneRemovalResponseLifetimeAndCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("test lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestPhoneRemoval(t, context.Background(), phoneRemovalServerRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("response lifetime ended before caller access")
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("response lost shared IO bound")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("cleanup did not cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("cleanup did not close response")
	}
	t.Run("earlier deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		response, err := IdentitytestPhoneRemoval(t, ctx, phoneRemovalServerRequest(t, server))
		if err != nil {
			t.Fatal("bounded request did not return headers")
		}
		defer response.Body.Close()
		want, _ := ctx.Deadline()
		got, ok := response.Request.Context().Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("phone removal extended caller deadline")
		}
	})
}

func TestIdentitytestPhoneRemovalSanitizesUncertainIOWithoutRetry(t *testing.T) {
	var calls int
	client := &http.Client{Transport: phoneRemovalTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	input := phoneRemovalTestRequest()
	origin, _ := url.Parse(input.Origin)
	body, err := phoneRemovalBody(input)
	if err != nil {
		t.Fatal("valid phone removal intent rejected")
	}
	response, err := sendPhoneRemoval(t, t.Context(), client, origin, input, body)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
		t.Fatal("uncertain IO was replayed, accepted or disclosed")
	}
}

func TestIdentitytestPhoneRemovalRequestRedactsCustody(t *testing.T) {
	input := PhoneRemovalRequest{Origin: "synthetic-private-origin", CSRF: "synthetic-private-CSRF", RequestKey: "synthetic-private-key", ProofID: "synthetic-private-proof", Number: "synthetic-private-number", IdentifierID: "synthetic-private-identifier", Reason: "synthetic-private-reason"}
	for _, value := range []any{input, &input} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") {
				t.Fatal("phone removal formatting disclosed custody")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("phone removal JSON export disclosed custody")
		}
	}
	if data, err := input.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("phone removal text export disclosed custody")
	}
}

func phoneRemovalTestRequest() PhoneRemovalRequest {
	jar, _ := cookiejar.New(nil)
	return PhoneRemovalRequest{Client: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}, Origin: "https://127.0.0.1:8443", CSRF: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", RequestKey: "original-phone-removal", ProofID: "AQEBAQEBAQEBAQEBAQEBAQ", Number: "+12025550123", IdentifierID: "original-phone", ExpectedIdentifierVersion: 7, ExpectedVerificationVersion: 3, Reason: "user-requested"}
}

func phoneRemovalServerRequest(t testing.TB, server *httptest.Server) PhoneRemovalRequest {
	t.Helper()
	input := phoneRemovalTestRequest()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	client.Jar = input.Client.Jar
	input.Client, input.Origin = &client, server.URL
	return input
}

type phoneRemovalTestTransport func(*http.Request) (*http.Response, error)

func (f phoneRemovalTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type phoneRemovalTestBody struct {
	io.Reader
	reads, closes int
}

func (b *phoneRemovalTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *phoneRemovalTestBody) Close() error               { b.closes++; return nil }
