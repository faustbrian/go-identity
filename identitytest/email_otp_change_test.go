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

const emailOTPChangeSend = "AAAAAAAAAAAAAAAAAAAAAg"
const emailOTPChangeReceipt = `{"accepted":true,"changed":false,"commandID":"` + emailOTPChangeSend + `","commitOutcome":"committed"}`

func TestIdentitytestEmailOTPChangePreservesOriginalDialog(t *testing.T) {
	var calls, captures atomic.Int32
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != strings.Repeat("A", 43) {
			t.Error("email change lost original native headers")
		}
		for name, value := range map[string]string{"__Host-session": "original-session", "__Host-identity_device": "original-device"} {
			cookie, err := r.Cookie(name)
			if err != nil || cookie.Value != value {
				t.Error("email change lost original browser custody")
			}
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
		if err != nil {
			t.Error("cannot read native change request")
			return
		}
		defer clear(body)
		switch r.URL.Path {
		case "/v1/otp/email-change-request":
			if string(body) != `{"flowID":"original-session-flow","originCommandID":"`+loginFlow+`","addressID":"original-candidate"}` || r.Header.Get("Idempotency-Key") != "original-change-send-key" || captures.Load() != 0 {
				t.Error("email change Send changed original committed candidate or caller key")
			}
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, emailOTPChangeReceipt)
		case "/v1/otp/email-change-confirm":
			if string(body) != `{"flowID":"original-session-flow","sendCommandID":"`+emailOTPChangeSend+`","code":"001234"}` || r.Header.Get("Idempotency-Key") != "" || captures.Load() != 1 {
				t.Error("email change confirmation changed flow, original Send or capture")
			}
			w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
			w.WriteHeader(http.StatusTemporaryRedirect)
			w.(http.Flusher).Flush()
			select {
			case <-release:
				io.WriteString(w, "original-native-change-response")
			case <-r.Context().Done():
			}
		default:
			t.Error("email change selected preauth, recovery or another native route")
		}
	}))
	t.Cleanup(server.Close)
	request := emailOTPChangeRequest(t, server)
	var transferred []byte
	request.Capture = func(ctx context.Context, command identity.CommandID) ([]byte, error) {
		captures.Add(1)
		deadline, bounded := ctx.Deadline()
		if command != emailOTPChangeSend || calls.Load() != 1 || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Error("email change capture lost committed original Send or bounded lifetime")
		}
		transferred = []byte("001234")
		return transferred, nil
	}
	transport, jar := request.Client.Transport, request.Client.Jar
	response, err := identitytest.IdentitytestEmailOTPChange(t, t.Context(), request)
	close(release)
	if err != nil || response == nil {
		t.Fatal("email change did not return the original unread response")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	deadline, bounded := response.Request.Context().Deadline()
	if err != nil || string(body) != "original-native-change-response" || response.StatusCode != http.StatusTemporaryRedirect || response.Header.Get("Location") != server.URL+"/must-not-follow" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != server.URL+"/v1/otp/email-change-confirm" || !bounded || time.Until(deadline) > 8*time.Second {
		t.Fatal("email change consumed or reconstructed the final native response")
	}
	origin, _ := url.Parse(server.URL)
	if calls.Load() != 2 || captures.Load() != 1 || request.Client.Jar != jar || request.Client.Transport != transport || len(jar.Cookies(origin)) != 2 || strings.Trim(string(transferred), "\x00") != "" {
		t.Fatal("email change retried, replaced browser custody or retained transferred code")
	}
}

func TestIdentitytestEmailOTPChangeStopsBeforeCaptureOnSendRefusal(t *testing.T) {
	for _, test := range []struct {
		name, body   string
		status       int
		cookie, csrf bool
	}{
		{"denied", `{"error":"synthetic-private"}`, 403, false, false},
		{"redirect", "", 307, false, false},
		{"uncertain", strings.Replace(emailOTPChangeReceipt, "committed", "unknown", 1), 202, false, false},
		{"not accepted", strings.Replace(emailOTPChangeReceipt, `"accepted":true`, `"accepted":false`, 1), 202, false, false},
		{"already changed", strings.Replace(emailOTPChangeReceipt, `"changed":false`, `"changed":true`, 1), 202, false, false},
		{"missing changed", strings.Replace(emailOTPChangeReceipt, `"changed":false,`, "", 1), 202, false, false},
		{"bad command", strings.Replace(emailOTPChangeReceipt, emailOTPChangeSend, "synthetic-private", 1), 202, false, false},
		{"native error", strings.TrimSuffix(emailOTPChangeReceipt, "}") + `,"error":"synthetic-private"}`, 202, false, false},
		{"address disclosure", strings.TrimSuffix(emailOTPChangeReceipt, "}") + `,"addressID":"synthetic-private"}`, 202, false, false},
		{"trailing JSON", emailOTPChangeReceipt + ` {}`, 202, false, false},
		{"oversized", strings.Repeat("x", 16385), 202, false, false},
		{"cookie", emailOTPChangeReceipt, 202, true, false},
		{"CSRF", emailOTPChangeReceipt, 202, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/otp/email-change-request" {
					t.Error("refused Send performed successor work")
				}
				if test.cookie {
					http.SetCookie(w, &http.Cookie{Name: "__Host-unexpected", Value: "synthetic-private", Path: "/", Secure: true})
				}
				if test.csrf {
					w.Header().Set("X-CSRF-Token", "synthetic-private")
				}
				w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			request := emailOTPChangeRequest(t, server)
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
				captures.Add(1)
				return []byte("001234"), nil
			}
			response, err := identitytest.IdentitytestEmailOTPChange(t, t.Context(), request)
			if err == nil || response != nil || captures.Load() != 0 || calls.Load() != 1 || strings.Contains(err.Error(), "private") {
				t.Fatal("Send refusal did not stop safely before capture and confirm")
			}
			origin, _ := url.Parse(server.URL)
			if len(request.Client.Jar.Cookies(origin)) != 2 {
				t.Fatal("refused Send replaced the original caller cookie custody")
			}
		})
	}
}

func TestIdentitytestEmailOTPChangeCleanupCancelsUnreadFinalBody(t *testing.T) {
	var response *http.Response
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/v1/otp/email-change-request" {
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, emailOTPChangeReceipt)
			return
		}
		if r.URL.Path != "/v1/otp/email-change-confirm" {
			t.Error("cleanup test selected an unexpected route")
		}
		w.WriteHeader(http.StatusForbidden)
		w.(http.Flusher).Flush()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
		case <-timer.C:
			t.Error("owner cleanup did not cancel its native response request")
		}
	}))
	t.Cleanup(server.Close)
	t.Run("original owner", func(t *testing.T) {
		request := emailOTPChangeRequest(t, server)
		request.Client.Timeout = 2 * time.Second
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		t.Cleanup(cancel)
		var err error
		response, err = identitytest.IdentitytestEmailOTPChange(t, ctx, request)
		if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
			t.Fatal("email change did not return unread native denial")
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > time.Second || response.Request.GetBody != nil {
			t.Fatal("email change renewed a shorter caller deadline or made confirmation replayable")
		}
	})
	if response == nil || !errors.Is(response.Request.Context().Err(), context.Canceled) {
		t.Fatal("email change cleanup left its dialog context live")
	}
	if _, err := io.ReadAll(response.Body); err == nil || calls.Load() != 2 {
		t.Fatal("email change cleanup left an unread response open or retried")
	}
}

func TestIdentitytestEmailOTPChangeCancellationDuringSendStopsCapture(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var captures, calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
		case <-timer.C:
			t.Error("caller cancellation did not reach its native Send request")
		}
	}))
	t.Cleanup(server.Close)
	request := emailOTPChangeRequest(t, server)
	request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
		captures.Add(1)
		return []byte("001234"), nil
	}
	response, err := identitytest.IdentitytestEmailOTPChange(t, ctx, request)
	if response != nil || !errors.Is(err, context.Canceled) || captures.Load() != 0 || calls.Load() != 1 {
		t.Fatal("email change cancellation lost its context error or performed successor work")
	}
}

func TestIdentitytestEmailOTPChangeCaptureFailureStopsAndClears(t *testing.T) {
	for _, mode := range []string{"error", "cancel", "empty", "short", "oversized", "control"} {
		t.Run(mode, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/otp/email-change-request" {
					t.Error("capture failure submitted confirm")
				}
				w.WriteHeader(202)
				io.WriteString(w, emailOTPChangeReceipt)
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request := emailOTPChangeRequest(t, server)
			var code []byte
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
				captures.Add(1)
				switch mode {
				case "error":
					code = []byte("001234")
					return code, errors.New("synthetic-private callback")
				case "cancel":
					code = []byte("001234")
					cancel()
					return code, context.Canceled
				case "short":
					code = []byte("123")
				case "oversized":
					code = []byte(strings.Repeat("1", 129))
				case "control":
					code = []byte("00123\n")
				}
				return code, nil
			}
			response, err := identitytest.IdentitytestEmailOTPChange(t, ctx, request)
			if err == nil || response != nil || calls.Load() != 1 || captures.Load() != 1 || strings.Contains(err.Error(), "private") || strings.Trim(string(code), "\x00") != "" {
				t.Fatal("capture failure leaked custody or continued the dialog")
			}
			if mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("capture cancellation lost context error")
			}
		})
	}
}

func TestIdentitytestEmailOTPChangeRejectsInvalidInput(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, mutate := range []func(*identitytest.EmailOTPChangeRequest){
		func(r *identitytest.EmailOTPChangeRequest) { r.Client = nil },
		func(r *identitytest.EmailOTPChangeRequest) { r.Client.Jar = nil },
		func(r *identitytest.EmailOTPChangeRequest) { r.Origin = "https://foreign.invalid" },
		func(r *identitytest.EmailOTPChangeRequest) { r.CSRF = "synthetic-private" },
		func(r *identitytest.EmailOTPChangeRequest) { r.FlowID = "" },
		func(r *identitytest.EmailOTPChangeRequest) { r.FlowID = "not a flow" },
		func(r *identitytest.EmailOTPChangeRequest) { r.OriginCommandID = "invalid" },
		func(r *identitytest.EmailOTPChangeRequest) { r.AddressID = "" },
		func(r *identitytest.EmailOTPChangeRequest) { r.SendKey = "" },
		func(r *identitytest.EmailOTPChangeRequest) { r.Capture = nil },
	} {
		request := emailOTPChangeRequest(t, server)
		mutate(&request)
		response, err := identitytest.IdentitytestEmailOTPChange(t, t.Context(), request)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("invalid email change input was not refused")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestEmailOTPChange(t, ctx, emailOTPChangeRequest(t, server)); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("email change ignored caller cancellation")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid email change input reached network")
	}
}

func TestIdentitytestEmailOTPChangeRequestRedactsCustody(t *testing.T) {
	request := identitytest.EmailOTPChangeRequest{CSRF: "synthetic-private", FlowID: "synthetic-private", AddressID: "synthetic-private", SendKey: "synthetic-private"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if strings.Contains(fmt.Sprintf(verb, request), "private") {
			t.Fatal("email change formatting exposed custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("email change JSON exposed custody")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("email change text exposed custody")
	}
}

func emailOTPChangeRequest(t *testing.T, server *httptest.Server) identitytest.EmailOTPChangeRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	origin, _ := url.Parse(server.URL)
	login.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "original-session", Path: "/", Secure: true, HttpOnly: true}, {Name: "__Host-identity_device", Value: "original-device", Path: "/", Secure: true, HttpOnly: true}})
	return identitytest.EmailOTPChangeRequest{Client: login.Client, Origin: server.URL, CSRF: strings.Repeat("A", 43), FlowID: "original-session-flow", OriginCommandID: loginFlow, AddressID: "original-candidate", SendKey: "original-change-send-key", Capture: func(context.Context, identity.CommandID) ([]byte, error) { return []byte("001234"), nil }}
}
