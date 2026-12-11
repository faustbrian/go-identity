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

func TestIdentitytestEmailAddressRemoveSendsOriginalSelfIntent(t *testing.T) {
	for _, versions := range [][2]uint64{{1, 1}, {9007199254740993, ^uint64(0) - 1}} {
		t.Run(fmt.Sprint(versions), func(t *testing.T) {
			request := emailRemoveTestRequest()
			request.ExpectedIdentifierVersion, request.ExpectedVerificationVersion = versions[0], versions[1]
			origin, _ := url.Parse(request.Origin)
			request.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-original-cookie", Path: "/", Secure: true, HttpOnly: true}})
			originalJar := request.Client.Jar
			var calls int
			responseBody := &emailRemoveTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
			client := &http.Client{Jar: originalJar, Transport: emailRemoveTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				wire, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.URL.String() != request.Origin+"/v1/email/address-remove" || r.GetBody != nil || r.ContentLength != int64(len(wire)) {
					t.Error("removal changed the native POST or made it replayable")
				}
				var got map[string]string
				want := map[string]string{
					"proofID": request.ProofID, "addressID": request.AddressID,
					"expectedIdentifierVersion": fmt.Sprint(versions[0]), "expectedVerificationVersion": fmt.Sprint(versions[1]),
					"reason": request.Reason, "primaryDisposition": "leave-unassigned", "recoveryDisposition": "preserve-verified-email",
				}
				if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) {
					t.Error("removal changed original intent, decimal strings or fixed self dispositions")
				}
				if r.Header.Get("Origin") != request.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != request.CSRF || r.Header.Get("Idempotency-Key") != request.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("removal changed caller-supplied CSRF, key or origin")
				}
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != "synthetic-original-cookie" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("removal changed original cookie custody or added authority")
				}
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"X-Csrf-Token": {"synthetic-native-proof"}}, Body: responseBody, Request: r}, nil
			})}
			body, err := emailAddressRemoveBody(request)
			if err != nil {
				t.Fatal("valid native removal intent rejected")
			}
			response, err := sendEmailAddressRemove(t, t.Context(), client, origin, request, body)
			if err != nil || response == nil || response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || responseBody.reads != 0 || responseBody.closes != 0 || calls != 1 || client.Jar != originalJar {
				t.Fatal("removal consumed or interpreted the native response or retried")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestEmailAddressRemovePreservesNativeResponsesAndOwnership(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			var redirects int
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/other")
				w.Header().Set("X-CSRF-Token", "synthetic-native-proof")
				w.Header().Set("Set-Cookie", "native-result=value; Path=/; Secure")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"synthetic-native-result"}`)
			}))
			t.Cleanup(server.Close)
			request := emailRemoveServerRequest(t, server)
			request.Client.Timeout = time.Second
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			response, err := IdentitytestEmailAddressRemove(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || response.Request.Context().Err() != nil {
				t.Fatal("removal interpreted native outcome or ended response lifetime early")
			}
			wire, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			origin, _ := url.Parse(request.Origin)
			cookies := originalJar.Cookies(origin)
			if readErr != nil || string(wire) != `{"error":"synthetic-native-result"}` || calls.Load() != 1 || redirects != 0 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != time.Second || len(cookies) != 1 || cookies[0].Name != "native-result" {
				t.Fatal("removal consumed the response, followed a redirect or changed borrowed client/jar ownership")
			}
		})
	}
}

func TestIdentitytestEmailAddressRemoveRejectsInvalidInputBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*EmailAddressRemoveRequest)
	}{
		{"no client", func(r *EmailAddressRemoveRequest) { r.Client = nil }},
		{"no jar", func(r *EmailAddressRemoveRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *EmailAddressRemoveRequest) { var jar *cookiejar.Jar; r.Client.Jar = jar }},
		{"no transport", func(r *EmailAddressRemoveRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *EmailAddressRemoveRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *EmailAddressRemoveRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{"foreign origin", func(r *EmailAddressRemoveRequest) { r.Origin = "https://example.invalid:8443" }},
		{"origin path", func(r *EmailAddressRemoveRequest) { r.Origin += "/" }},
		{"absent CSRF", func(r *EmailAddressRemoveRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *EmailAddressRemoveRequest) { r.CSRF = "synthetic-private-invalid" }},
		{"absent key", func(r *EmailAddressRemoveRequest) { r.RequestKey = "" }},
		{"long key", func(r *EmailAddressRemoveRequest) { r.RequestKey = strings.Repeat("a", 257) }},
		{"invalid key", func(r *EmailAddressRemoveRequest) { r.RequestKey = "synthetic private key" }},
		{"absent proof", func(r *EmailAddressRemoveRequest) { r.ProofID = "" }},
		{"noncanonical proof", func(r *EmailAddressRemoveRequest) { r.ProofID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"invalid proof", func(r *EmailAddressRemoveRequest) { r.ProofID = "synthetic-private-proof" }},
		{"absent address", func(r *EmailAddressRemoveRequest) { r.AddressID = "" }},
		{"long address", func(r *EmailAddressRemoveRequest) { r.AddressID = strings.Repeat("a", 129) }},
		{"invalid UTF8 address", func(r *EmailAddressRemoveRequest) { r.AddressID = string([]byte{0xff}) }},
		{"control address", func(r *EmailAddressRemoveRequest) { r.AddressID = "original\naddress" }},
		{"zero identifier version", func(r *EmailAddressRemoveRequest) { r.ExpectedIdentifierVersion = 0 }},
		{"overflow identifier version", func(r *EmailAddressRemoveRequest) { r.ExpectedIdentifierVersion = ^uint64(0) }},
		{"zero verification version", func(r *EmailAddressRemoveRequest) { r.ExpectedVerificationVersion = 0 }},
		{"overflow verification version", func(r *EmailAddressRemoveRequest) { r.ExpectedVerificationVersion = ^uint64(0) }},
		{"absent reason", func(r *EmailAddressRemoveRequest) { r.Reason = "" }},
		{"long reason", func(r *EmailAddressRemoveRequest) { r.Reason = strings.Repeat("a", 65) }},
		{"uppercase reason", func(r *EmailAddressRemoveRequest) { r.Reason = "User-requested" }},
		{"numeric first reason", func(r *EmailAddressRemoveRequest) { r.Reason = "1-requested" }},
		{"punctuation first reason", func(r *EmailAddressRemoveRequest) { r.Reason = "-requested" }},
		{"mailbox reason", func(r *EmailAddressRemoveRequest) { r.Reason = "mailbox@example.invalid" }},
		{"whitespace reason", func(r *EmailAddressRemoveRequest) { r.Reason = "user requested" }},
		{"nonASCII reason", func(r *EmailAddressRemoveRequest) { r.Reason = "rémoval" }},
		{"invalid UTF8 reason", func(r *EmailAddressRemoveRequest) { r.Reason = string([]byte{0xff}) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := emailRemoveServerRequest(t, server)
			test.change(&request)
			response, err := IdentitytestEmailAddressRemove(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") || calls.Load() != 0 {
				t.Fatal("invalid removal input reached IO or disclosed custody")
			}
		})
	}
}

func TestIdentitytestEmailAddressRemoveAcceptsNativeReasonAndKeyBounds(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	for _, reason := range []string{"a", "user-requested_1.v2", strings.Repeat("a", 64)} {
		for _, key := range []string{"a", strings.Repeat("k", 256)} {
			request := emailRemoveServerRequest(t, server)
			request.Reason, request.RequestKey = reason, key
			response, err := IdentitytestEmailAddressRemove(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != http.StatusNoContent {
				t.Fatal("native reason or original key boundary rejected")
			}
			_ = response.Body.Close()
		}
	}
	if calls.Load() != 6 {
		t.Fatal("valid native boundary input did not make exactly one request")
	}
}

func TestIdentitytestEmailAddressRemoveRequiresTestAndContextOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestEmailAddressRemove(owner, t.Context(), emailRemoveTestRequest())
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("removal accepted absent test ownership")
		}
	}
	response, err := IdentitytestEmailAddressRemove(t, nil, emailRemoveTestRequest())
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("removal accepted absent context ownership")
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
		response, err := IdentitytestEmailAddressRemove(t, ctx, emailRemoveTestRequest())
		if response != nil || !errors.Is(err, want) {
			t.Fatal("removal lost original context failure")
		}
	}
}

func TestIdentitytestEmailAddressRemoveResponseCleanupAndDeadline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("test lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestEmailAddressRemove(t, context.Background(), emailRemoveServerRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("removal response lifetime ended before caller access")
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("removal response lost shared IO bound")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel removal response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close removal response")
	}
	t.Run("earlier deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		response, err := IdentitytestEmailAddressRemove(t, ctx, emailRemoveServerRequest(t, server))
		if err != nil {
			t.Fatal("bounded removal request did not return headers")
		}
		defer response.Body.Close()
		want, _ := ctx.Deadline()
		got, ok := response.Request.Context().Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("removal extended caller deadline")
		}
	})
}

func TestIdentitytestEmailAddressRemoveSanitizesUncertainIOWithoutRetry(t *testing.T) {
	var calls int
	client := &http.Client{Transport: emailRemoveTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	request := emailRemoveTestRequest()
	origin, _ := url.Parse(request.Origin)
	body, err := emailAddressRemoveBody(request)
	if err != nil {
		t.Fatal("valid native removal intent rejected")
	}
	response, err := sendEmailAddressRemove(t, t.Context(), client, origin, request, body)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
		t.Fatal("uncertain removal IO was replayed, accepted or disclosed")
	}
}

func TestIdentitytestEmailAddressRemoveRequestRedactsCustody(t *testing.T) {
	request := EmailAddressRemoveRequest{Origin: "synthetic-private-origin", CSRF: "synthetic-private-CSRF", RequestKey: "synthetic-private-key", ProofID: "synthetic-private-proof", AddressID: "synthetic-private-address", Reason: "synthetic-private-reason"}
	for _, value := range []any{request, &request} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") {
				t.Fatal("removal formatting disclosed borrowed custody")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("removal JSON export disclosed borrowed custody")
		}
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("removal text export disclosed borrowed custody")
	}
}

func emailRemoveTestRequest() EmailAddressRemoveRequest {
	jar, _ := cookiejar.New(nil)
	return EmailAddressRemoveRequest{Client: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}, Origin: "https://127.0.0.1:8443", CSRF: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", RequestKey: "original-email-removal", ProofID: "AQEBAQEBAQEBAQEBAQEBAQ", AddressID: "original-address", ExpectedIdentifierVersion: 7, ExpectedVerificationVersion: 3, Reason: "user-requested"}
}

func emailRemoveServerRequest(t testing.TB, server *httptest.Server) EmailAddressRemoveRequest {
	t.Helper()
	request := emailRemoveTestRequest()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	client.Jar = request.Client.Jar
	request.Client, request.Origin = &client, server.URL
	return request
}

type emailRemoveTestTransport func(*http.Request) (*http.Response, error)

func (f emailRemoveTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type emailRemoveTestBody struct {
	io.Reader
	reads, closes int
}

func (b *emailRemoveTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *emailRemoveTestBody) Close() error               { b.closes++; return nil }
