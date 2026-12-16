package identitytest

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
)

func accountSetSelectTestRequest(server *httptest.Server) SessionAccountSetSelectRequest {
	client := server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	return SessionAccountSetSelectRequest{
		Client: client, Origin: server.URL,
		Container: http.Cookie{Name: "__Host-identity-account-set", Value: "original-sealed-container"},
		Slots: []http.Cookie{
			{Name: "__Host-identity-account-slot-1", Value: cookieRefreshTestOriginal},
			{Name: "__Host-identity-account-slot-2", Value: cookieRefreshTestProof},
		},
		CallerSlot: 2, CurrentCSRF: cookieRefreshTestProof, TargetCSRF: cookieRefreshTestOriginal,
		ContainerID: "original-container", TargetSessionID: "original-target", ExpectedSetVersion: 3,
		RequestKey: "original-account-selection-key",
	}
}

func TestIdentitytestSessionAccountSetSelectOriginalWireAndNativeResponse(t *testing.T) {
	for _, status := range []int{200, 403, 409, 503, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var body map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 3 || string(body["containerID"]) != `"original-container"` || string(body["targetSessionID"]) != `"original-target"` || string(body["expectedSetVersion"]) != "3" {
					t.Error("selection changed original JSON intent")
				}
				if r.Method != "POST" || r.URL.RequestURI() != "/v1/session/select-active" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Account-Set-Caller-Slot") != "2" || r.Header.Get("X-CSRF-Token") != cookieRefreshTestProof || r.Header.Get("X-Account-Set-Target-CSRF") != cookieRefreshTestOriginal || r.Header.Get("Idempotency-Key") != "original-account-selection-key" || r.Header.Get("Authorization") != "" {
					t.Error("selection changed original authority or headers")
				}
				cookies := r.Cookies()
				if len(cookies) != 3 || cookies[0].Name != "__Host-identity-account-set" || cookies[0].Value != "original-sealed-container" || cookies[1].Name != "__Host-identity-account-slot-1" || cookies[1].Value != cookieRefreshTestOriginal || cookies[2].Name != "__Host-identity-account-slot-2" || cookies[2].Value != cookieRefreshTestProof {
					t.Error("selection lost exact original cookie custody")
				}
				w.Header().Set("Location", "https://"+r.Host+"/unexpected")
				w.Header().Add("Set-Cookie", "native-result=untouched; Secure; Path=/")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"unchanged"}`)
			}))
			t.Cleanup(server.Close)
			input := accountSetSelectTestRequest(server)
			jar := new(accountSetSelectRejectJar)
			input.Client.Jar = jar
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy invoked"); return nil }
			response, err := IdentitytestSessionAccountSetSelect(t, t.Context(), input)
			if err != nil || response == nil {
				t.Fatal("selection did not return native response")
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != `{"native":"unchanged"}` || response.StatusCode != status || calls.Load() != 1 || jar.calls.Load() != 0 || len(response.Cookies()) != 1 || response.Request.GetBody != nil {
				t.Fatal("selection transformed native response, consulted jar, retried or followed redirect")
			}
		})
	}
}

type accountSetSelectRejectJar struct{ calls atomic.Int32 }

func (j *accountSetSelectRejectJar) Cookies(*url.URL) []*http.Cookie     { j.calls.Add(1); return nil }
func (j *accountSetSelectRejectJar) SetCookies(*url.URL, []*http.Cookie) { j.calls.Add(1) }

func TestIdentitytestSessionAccountSetSelectCancellation(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
		close(stopped)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := IdentitytestSessionAccountSetSelect(t, ctx, accountSetSelectTestRequest(server))
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("selection never reached server")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("selection lost caller cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("selection ignored cancellation")
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("selection leaked server request")
	}
}

func TestSessionAccountSetSelectRequestRedactsCustody(t *testing.T) {
	input := SessionAccountSetSelectRequest{RequestKey: "private-request-key", CurrentCSRF: "private-current", TargetCSRF: "private-target"}
	if strings.Contains(fmt.Sprintf("%+v %#v", input, &input), "private-") {
		t.Fatal("request formatting disclosed custody")
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("request allowed implicit credential serialization")
	}
	if _, err := input.MarshalText(); err == nil {
		t.Fatal("request allowed textual credential serialization")
	}
}

func TestIdentitytestSessionAccountSetSelectRejectsMissingInputsBeforeIO(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("invalid input reached HTTP") }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*SessionAccountSetSelectRequest)
	}{
		{"client", func(r *SessionAccountSetSelectRequest) { r.Client = nil }},
		{"origin", func(r *SessionAccountSetSelectRequest) { r.Origin += "/" }},
		{"container", func(r *SessionAccountSetSelectRequest) { r.Container = http.Cookie{} }},
		{"slot", func(r *SessionAccountSetSelectRequest) { r.Slots = r.Slots[:1] }},
		{"caller", func(r *SessionAccountSetSelectRequest) { r.CallerSlot = 0 }},
		{"current proof", func(r *SessionAccountSetSelectRequest) { r.CurrentCSRF = "" }},
		{"target proof", func(r *SessionAccountSetSelectRequest) { r.TargetCSRF = "" }},
		{"container ID", func(r *SessionAccountSetSelectRequest) { r.ContainerID = "" }},
		{"target ID", func(r *SessionAccountSetSelectRequest) { r.TargetSessionID = "" }},
		{"version", func(r *SessionAccountSetSelectRequest) { r.ExpectedSetVersion = 0 }},
		{"key", func(r *SessionAccountSetSelectRequest) { r.RequestKey = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := accountSetSelectTestRequest(server)
			test.change(&input)
			response, err := IdentitytestSessionAccountSetSelect(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("missing input was not rejected")
			}
		})
	}
}

func TestIdentitytestSessionAccountSetSelectRequiresLifecycleAndContext(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestSessionAccountSetSelect(owner, t.Context(), SessionAccountSetSelectRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("selection accepted missing lifecycle owner")
		}
	}
	response, err := IdentitytestSessionAccountSetSelect(t, nil, SessionAccountSetSelectRequest{})
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("selection accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err = IdentitytestSessionAccountSetSelect(t, ctx, SessionAccountSetSelectRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("selection ignored prior cancellation")
	}
}

func TestIdentitytestSessionAccountSetSelectCleanupClosesNativeBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"native":"owner-closes"}`)
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("request owner", func(t *testing.T) {
		var err error
		response, err = IdentitytestSessionAccountSetSelect(t, t.Context(), accountSetSelectTestRequest(server))
		if err != nil || response == nil {
			t.Fatal("selection failed before cleanup assertion")
		}
	})
	if response == nil {
		t.Fatal("selection response absent")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup left borrowed response body open")
	}
}
