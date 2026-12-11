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

func TestIdentitytestUserAnonymizationPreservesAdmissionAndOriginalKeyReplay(t *testing.T) {
	var calls atomic.Int32
	const receipt = `{"commitOutcome":"committed","status":"pending","cascadeID":"native-cascade"}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		sessionCookie, sessionErr := r.Cookie("__Host-session")
		deviceCookie, deviceErr := r.Cookie("__Host-identity_device")
		if r.Method != http.MethodPost || r.URL.Path != "/v1/user/anonymize" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != changeSynchronizer || len(r.Header.Values("X-CSRF-Token")) != 1 || r.Header.Get("Idempotency-Key") != "original-anonymization-key" || len(r.Header.Values("Idempotency-Key")) != 1 {
			t.Error("anonymization changed the original native request or authority headers")
		}
		if sessionErr != nil || sessionCookie.Value != "synthetic-original-session" || deviceErr != nil || deviceCookie.Value != "synthetic-original-device" || len(r.Cookies()) != 2 {
			t.Error("anonymization changed original browser custody")
		}
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["userID"] != "Original/User?Ü&=+%" || body["reason"] != "privacy-request:Ü" {
			t.Error("anonymization changed original native target or reason")
		}
		password, present := body["password"]
		if call == 1 && (len(body) != 3 || !present || password != "synthetic-private-password") || call == 2 && (len(body) != 2 || present) || call > 2 {
			t.Error("anonymization lost password presence or repeated the finite dialog")
		}
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, receipt)
	}))
	t.Cleanup(server.Close)
	request := userAnonymizationFixtureRequest(t, server)
	for range 2 {
		response, err := identitytest.IdentitytestUserAnonymization(t, t.Context(), request)
		if err != nil || response == nil {
			t.Fatal("finite anonymization request failed")
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil || string(body) != receipt || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Request.GetBody != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("anonymization changed native pending receipt or transport custody")
		}
		request.Password = nil
	}
	if calls.Load() != 2 {
		t.Fatal("anonymization did not make exactly one request per caller operation")
	}
}

func TestIdentitytestUserAnonymizationReturnsUnreadResponseWithoutChangingCustody(t *testing.T) {
	for _, status := range []int{200, 403, 409, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			body := strings.Repeat("native-response-", 2000)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-unexpected-session", Path: "/", Secure: true, HttpOnly: true})
				w.Header().Set("Location", "/must-not-follow")
				w.Header().Set("X-CSRF-Token", "synthetic-unexpected-synchronizer")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			request := userAnonymizationFixtureRequest(t, server)
			transport, jar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestUserAnonymization(t, t.Context(), request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("anonymization consumed or rejected the native final response")
			}
			defer response.Body.Close()
			data, readErr := io.ReadAll(response.Body)
			deadline, bounded := response.Request.Context().Deadline()
			if readErr != nil || string(data) != body || response.StatusCode != status || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") != "synthetic-unexpected-synchronizer" {
				t.Fatal("anonymization reconstructed or consumed the native response")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || calls.Load() != 1 || response.Request.GetBody != nil || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("anonymization lost bounded independent IO or changed caller configuration")
			}
			origin, _ := url.Parse(server.URL)
			for _, cookie := range jar.Cookies(origin) {
				if cookie.Name == "__Host-session" && cookie.Value != "synthetic-original-session" {
					t.Fatal("anonymization response replaced original session custody")
				}
			}
		})
	}
}

func TestIdentitytestUserAnonymizationRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.UserAnonymizationRequest)
	}{
		{"no client", func(r *identitytest.UserAnonymizationRequest) { r.Client = nil }},
		{"no jar", func(r *identitytest.UserAnonymizationRequest) { r.Client.Jar = nil }},
		{"unverified TLS", func(r *identitytest.UserAnonymizationRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.UserAnonymizationRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"origin path", func(r *identitytest.UserAnonymizationRequest) { r.Origin += "/" }},
		{"empty user", func(r *identitytest.UserAnonymizationRequest) { r.UserID = "" }},
		{"oversized user", func(r *identitytest.UserAnonymizationRequest) { r.UserID = strings.Repeat("u", 129) }},
		{"spaced user", func(r *identitytest.UserAnonymizationRequest) { r.UserID = "private user" }},
		{"empty reason", func(r *identitytest.UserAnonymizationRequest) { r.Reason = "" }},
		{"spaced reason", func(r *identitytest.UserAnonymizationRequest) { r.Reason = "privacy request" }},
		{"oversized reason", func(r *identitytest.UserAnonymizationRequest) { r.Reason = strings.Repeat("r", 513) }},
		{"invalid UTF-8", func(r *identitytest.UserAnonymizationRequest) { r.Reason = "private\xff" }},
		{"empty password", func(r *identitytest.UserAnonymizationRequest) { r.Password = new("") }},
		{"invalid password UTF-8", func(r *identitytest.UserAnonymizationRequest) { r.Password = new("private\xff") }},
		{"expanded JSON", func(r *identitytest.UserAnonymizationRequest) { r.Password = new(strings.Repeat("\x00", 3000)) }},
		{"empty synchronizer", func(r *identitytest.UserAnonymizationRequest) { r.Synchronizer = "" }},
		{"empty key", func(r *identitytest.UserAnonymizationRequest) { r.RequestKey = "" }},
		{"invalid key", func(r *identitytest.UserAnonymizationRequest) { r.RequestKey = "private\r\nheader" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := userAnonymizationFixtureRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestUserAnonymization(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid anonymization input was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid anonymization input reached the network")
	}
}

func TestIdentitytestUserAnonymizationPreservesCancellationAndCleanup(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestUserAnonymization(owner, context.Background(), identitytest.UserAnonymizationRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("anonymization accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestUserAnonymization(t, nil, identitytest.UserAnonymizationRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("anonymization accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestUserAnonymization(t, ctx, identitytest.UserAnonymizationRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("anonymization lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("final body lifetime", func(t *testing.T) {
		response, err = identitytest.IdentitytestUserAnonymization(t, t.Context(), userAnonymizationFixtureRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("anonymization canceled final response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel final response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the final response body")
	}
}

func TestIdentitytestUserAnonymizationSanitizesTransportFailureWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("test transport could not close its own connection")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestUserAnonymization(t, t.Context(), userAnonymizationFixtureRequest(t, server))
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || strings.Contains(err.Error(), "private") || calls.Load() != 1 {
		t.Fatal("anonymization transport failure disclosed custody or retried")
	}
}

func TestUserAnonymizationRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.UserAnonymizationRequest{Origin: "https://private.invalid:8443", UserID: "private-user", Reason: "private-reason", Password: new("private-password"), Synchronizer: "private-csrf", RequestKey: "private-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("anonymization formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("anonymization request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("anonymization request allowed implicit text export")
	}
}

func userAnonymizationFixtureRequest(t testing.TB, server *httptest.Server) identitytest.UserAnonymizationRequest {
	t.Helper()
	request := passwordChangeFixtureRequest(t, server)
	return identitytest.UserAnonymizationRequest{Client: request.Client, Origin: server.URL, UserID: "Original/User?Ü&=+%", Reason: "privacy-request:Ü", Password: new("synthetic-private-password"), Synchronizer: changeSynchronizer, RequestKey: "original-anonymization-key"}
}
