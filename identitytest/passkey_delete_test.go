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
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const passkeyDeleteTestCommand = "AAAAAAAAAAAAAAAAAAAAAQ"

func TestIdentitytestPasskeyDeleteSendsExactNativePhaseIntent(t *testing.T) {
	// These inert transport fixtures prove wire shape, not genuine WebAuthn.
	// The primary-owned Reference consumer proves native assertion authority.
	const assertion = `{"id":"inert","rawId":"inert","type":"public-key","response":{"clientDataJSON":"inert","authenticatorData":"inert","signature":"inert"}}`
	for _, phase := range []string{"options", "complete", "recover"} {
		t.Run(phase, func(t *testing.T) {
			request := passkeyDeleteTestRequest(t)
			request.ReferenceID = "reference/Ü+?&=original"
			request.ExpectedVersion = ^uint64(0) - 1
			ceremonyID, commandID := "", ""
			var responseJSON json.RawMessage
			wantResponse := ""
			wantFields := 3
			if phase == "complete" {
				ceremonyID, responseJSON, wantFields = passkeyDeleteTestCommand, json.RawMessage(assertion), 5
				wantResponse = assertion
			}
			if phase == "recover" {
				commandID, wantFields = passkeyDeleteTestCommand, 4
			}
			wire, err := passkeyDeleteBody(request, phase, ceremonyID, responseJSON, commandID)
			if err != nil {
				t.Fatal("valid native removal intent was rejected")
			}
			origin, _ := url.Parse(request.Origin)
			cookie, err := originalRefreshCookie(request.Session, origin)
			if err != nil {
				t.Fatal("original removal fixture was not usable")
			}
			var calls int
			client := &http.Client{Transport: passkeyDeleteTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				body, readErr := io.ReadAll(r.Body)
				_ = r.Body.Close()
				var fields map[string]json.RawMessage
				var got struct {
					Phase           string          `json:"phase"`
					ReferenceID     string          `json:"referenceID"`
					ExpectedVersion uint64          `json:"expectedVersion"`
					CeremonyID      string          `json:"ceremonyID"`
					Response        json.RawMessage `json:"response"`
					CommandID       string          `json:"commandID"`
				}
				if readErr != nil || json.Unmarshal(body, &fields) != nil || json.Unmarshal(body, &got) != nil || len(fields) != wantFields || got.Phase != phase || got.ReferenceID != request.ReferenceID || got.ExpectedVersion != request.ExpectedVersion || got.CeremonyID != ceremonyID || got.CommandID != commandID || string(got.Response) != string(responseJSON) {
					t.Error("removal changed original phase, target, version or assertion intent")
				}
				if r.Method != http.MethodPost || r.URL.String() != request.Origin+"/v1/passkey/delete" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.GetBody != nil || r.ContentLength != int64(len(body)) || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
					t.Error("removal changed the bounded query-free non-replayable native POST")
				}
				if r.Host != "identity.example:8444" || r.Header.Get("Origin") != request.ReferenceOrigin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != request.CSRF || r.Header.Get("Idempotency-Key") != request.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("removal changed original origin, synchronizer or explicit key")
				}
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].Value != cookie.Value || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("removal changed original cookie or added alternate authority")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"replayed":true}`)), Request: r}, nil
			})}
			// Only an explicit caller repeat sends the same original intent/key.
			for range 2 {
				response, err := sendPasskeyDelete(t, t.Context(), client, passkeyDeleteTestRoute(t, request), request, cookie, wire)
				if err != nil || response == nil {
					t.Fatal("finite native removal request failed")
				}
				_ = response.Body.Close()
			}
			if calls != 2 || string(responseJSON) != wantResponse || request.ExpectedVersion != ^uint64(0)-1 {
				t.Fatal("removal repeated automatically or modified borrowed intent")
			}
		})
	}
}

func TestIdentitytestPasskeyDeletePreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			request := passkeyDeleteTestRequest(t)
			origin, _ := url.Parse(request.Origin)
			wire, _ := passkeyDeleteBody(request, "options", "", nil, "")
			cookie, _ := originalRefreshCookie(request.Session, origin)
			body := &passkeyDeleteTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
			original := &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://foreign.invalid/private"}, "Set-Cookie": {"synthetic-private-successor"}, "X-Csrf-Token": {"synthetic-private-proof"}, "Retry-After": {"7"}}, Body: body}
			var calls int
			client := &http.Client{Transport: passkeyDeleteTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				_ = r.Body.Close()
				original.Request = r
				return original, nil
			}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			var response *http.Response
			t.Run("request lifetime", func(t *testing.T) {
				var err error
				response, err = sendPasskeyDelete(t, t.Context(), client, passkeyDeleteTestRoute(t, request), request, cookie, wire)
				if err != nil || response != original || body.reads != 0 || body.closes != 0 || calls != 1 || response.Header.Get("Set-Cookie") != "synthetic-private-successor" || response.Header.Get("X-CSRF-Token") != "synthetic-private-proof" || response.Header.Get("Retry-After") != "7" {
					t.Fatal("removal consumed, replaced, reclassified or followed the native response")
				}
			})
			if response != original || body.reads != 0 || body.closes != 1 {
				t.Fatal("removal response cleanup did not retain unread caller custody")
			}
		})
	}
}

func TestIdentitytestPasskeyDeleteRejectsInvalidInputsBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*PasskeyDeleteRequest)
	}{
		{"no client", func(r *PasskeyDeleteRequest) { r.Client = nil }},
		{"no transport", func(r *PasskeyDeleteRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *PasskeyDeleteRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *PasskeyDeleteRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{"ambient proxy", func(r *PasskeyDeleteRequest) { r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment }},
		{"foreign origin", func(r *PasskeyDeleteRequest) { r.Origin = "https://private.invalid:8443" }},
		{"different origin port", func(r *PasskeyDeleteRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"HTTP origin", func(r *PasskeyDeleteRequest) { r.Origin = "http://127.0.0.1:8443" }},
		{"origin path", func(r *PasskeyDeleteRequest) { r.Origin += "/" }},
		{"origin query", func(r *PasskeyDeleteRequest) { r.Origin += "?target=private" }},
		{"missing RP origin", func(r *PasskeyDeleteRequest) { r.ReferenceOrigin = "" }},
		{"IP RP origin", func(r *PasskeyDeleteRequest) { r.ReferenceOrigin = r.Origin }},
		{"unadopted session", func(r *PasskeyDeleteRequest) { r.Session = SessionFixture{} }},
		{"no CSRF", func(r *PasskeyDeleteRequest) { r.CSRF = "" }},
		{"bad CSRF", func(r *PasskeyDeleteRequest) { r.CSRF = "private-proof" }},
		{"no key", func(r *PasskeyDeleteRequest) { r.RequestKey = "" }},
		{"oversized key", func(r *PasskeyDeleteRequest) { r.RequestKey = strings.Repeat("a", 257) }},
		{"bad key", func(r *PasskeyDeleteRequest) { r.RequestKey = "private key" }},
		{"no reference", func(r *PasskeyDeleteRequest) { r.ReferenceID = "" }},
		{"reference space", func(r *PasskeyDeleteRequest) { r.ReferenceID = " private-reference" }},
		{"reference control", func(r *PasskeyDeleteRequest) { r.ReferenceID = "private\x7f" }},
		{"reference invalid UTF8", func(r *PasskeyDeleteRequest) { r.ReferenceID = "private\xff" }},
		{"oversized reference", func(r *PasskeyDeleteRequest) { r.ReferenceID = strings.Repeat("é", 65) }},
		{"zero version", func(r *PasskeyDeleteRequest) { r.ExpectedVersion = 0 }},
		{"overflow version", func(r *PasskeyDeleteRequest) { r.ExpectedVersion = ^uint64(0) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := passkeyDeleteTestRequest(t)
			test.change(&request)
			response, err := IdentitytestPasskeyDeleteOptions(t, t.Context(), PasskeyDeleteOptionsRequest{request})
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), request.Origin) {
				t.Fatal("invalid removal reached IO or disclosed private intent")
			}
		})
	}
}

func TestIdentitytestPasskeyDeleteCompletionAndRecoveryValidateNativeEnvelopes(t *testing.T) {
	request := passkeyDeleteTestRequest(t)
	for _, assertion := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`[]`), json.RawMessage(`"private"`), json.RawMessage(`{} {}`), json.RawMessage("{\"private\":\"\xff\"}"), json.RawMessage(`{"padding":"` + strings.Repeat("a", 262144) + `"}`)} {
		response, err := IdentitytestPasskeyDeleteComplete(t, t.Context(), PasskeyDeleteCompleteRequest{PasskeyDeleteRequest: request, CeremonyID: passkeyDeleteTestCommand, Response: assertion})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private") {
			t.Fatal("malformed or oversized removal assertion reached IO or leaked input")
		}
	}
	for _, command := range []string{"", "private-command", strings.Repeat("A", 23), "AAAAAAAAAAAAAAAAAAAAAB"} {
		response, err := IdentitytestPasskeyDeleteComplete(t, t.Context(), PasskeyDeleteCompleteRequest{PasskeyDeleteRequest: request, CeremonyID: command, Response: json.RawMessage(`{}`)})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("completion accepted a noncanonical ceremony locator")
		}
		response, err = IdentitytestPasskeyDeleteRecover(t, t.Context(), PasskeyDeleteRecoverRequest{PasskeyDeleteRequest: request, CommandID: command})
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("recovery accepted a noncanonical completion locator")
		}
	}
	// Native validates assertion authority, not this transport envelope. Even an
	// empty object is forwarded for native denial; no assertion is fabricated.
	for _, assertion := range []json.RawMessage{json.RawMessage(`{}`), json.RawMessage(" \n{}\t "), json.RawMessage(`{"padding":"` + strings.Repeat("a", 262130) + `"}`)} {
		if _, err := passkeyDeleteBody(request, "complete", passkeyDeleteTestCommand, assertion, ""); err != nil {
			t.Fatal("bounded native object envelope was rejected")
		}
	}
	assertion := json.RawMessage(`{"padding":"` + strings.Repeat("<&", 131065) + `"}`)
	wire, err := passkeyDeleteBody(request, "complete", passkeyDeleteTestCommand, assertion, "")
	defer clear(wire)
	var transferred struct{ Response json.RawMessage }
	if err != nil || json.Unmarshal(wire, &transferred) != nil || string(transferred.Response) != string(assertion) {
		t.Fatal("native-sized removal assertion expanded during serialization")
	}
}

func TestIdentitytestPasskeyDeleteLifetimeBoundsAndUncertainIO(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestPasskeyDeleteOptions(owner, context.Background(), PasskeyDeleteOptionsRequest{}); response != nil || err == nil {
			t.Fatal("removal accepted missing lifecycle owner")
		}
	}
	if response, err := IdentitytestPasskeyDeleteOptions(t, nil, PasskeyDeleteOptionsRequest{}); response != nil || err == nil {
		t.Fatal("removal accepted missing context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestPasskeyDeleteOptions(t, ctx, PasskeyDeleteOptionsRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("removal lost original context cancellation")
	}
	request := passkeyDeleteTestRequest(t)
	route, transport, err := newPasskeyReferenceRoute(request.Client, request.Origin, request.ReferenceOrigin)
	if err != nil {
		t.Fatal("valid bounded removal client rejected")
	}
	request.Client.Timeout = time.Second
	request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
	bounded, stop, client := newLoginClient(t, t.Context(), request.Client, transport)
	defer stop()
	client.Jar = nil
	deadline, ok := bounded.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || client.Timeout != time.Second || client.Transport == request.Client.Transport || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("removal lost bounded cloned IO or no-redirect policy")
	}
	var calls int
	client.Transport = passkeyDeleteTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		_ = r.Body.Close()
		return nil, errors.New("synthetic-private-transport-detail")
	})
	wire, _ := passkeyDeleteBody(request, "options", "", nil, "")
	cookie, _ := originalRefreshCookie(request.Session, &route.endpoint)
	response, err := sendPasskeyDelete(t, bounded, client, route, request, cookie, wire)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || calls != 1 || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), request.Origin) {
		t.Fatal("uncertain removal was retried, acknowledged or disclosed private transport detail")
	}
	var expired PasskeyDeleteRequest
	t.Run("fixture lifetime", func(t *testing.T) { expired = passkeyDeleteTestRequest(t) })
	if response, err := IdentitytestPasskeyDeleteOptions(t, t.Context(), PasskeyDeleteOptionsRequest{expired}); response != nil || err == nil {
		t.Fatal("removal accepted a cleaned-up original fixture")
	}
}

func TestIdentitytestPasskeyDeleteRequestsRedactCustody(t *testing.T) {
	base := PasskeyDeleteRequest{Origin: "synthetic-private-origin", ReferenceOrigin: "synthetic-private-rp", CSRF: "synthetic-private-proof",
		RequestKey: "synthetic-private-key", ReferenceID: "synthetic-private-reference"}
	options := PasskeyDeleteOptionsRequest{base}
	complete := PasskeyDeleteCompleteRequest{PasskeyDeleteRequest: base, CeremonyID: "synthetic-private-ceremony", Response: json.RawMessage(`{"private":"assertion"}`)}
	recoverRequest := PasskeyDeleteRecoverRequest{PasskeyDeleteRequest: base, CommandID: "synthetic-private-command"}
	for _, request := range []any{base, &base, options, &options, complete, &complete, recoverRequest, &recoverRequest} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if printed := fmt.Sprintf(format, request); strings.Contains(printed, "private") || !strings.Contains(printed, "REDACTED") {
				t.Fatal("removal request formatting disclosed borrowed custody")
			}
		}
		if body, err := json.Marshal(request); err == nil || strings.Contains(string(body), "private") || strings.Contains(err.Error(), "private") {
			t.Fatal("removal request implicitly exported private JSON")
		}
		text, err := request.(interface{ MarshalText() ([]byte, error) }).MarshalText()
		if err == nil || strings.Contains(string(text), "private") || strings.Contains(err.Error(), "private") {
			t.Fatal("removal request implicitly exported private text")
		}
	}
}

func passkeyDeleteTestRequest(t testing.TB) PasskeyDeleteRequest {
	t.Helper()
	const origin = "https://127.0.0.1:8443"
	return PasskeyDeleteRequest{
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}},
		Origin: origin, ReferenceOrigin: "https://identity.example:8444", Session: *adminRevokeAllTestFixture(t, origin, "__Host-identity", false),
		CSRF: adminRevokeAllTestProof, RequestKey: "m39-passkey-delete-original", ReferenceID: "original-reference", ExpectedVersion: 7,
	}
}

func passkeyDeleteTestRoute(t testing.TB, r PasskeyDeleteRequest) passkeyReferenceRoute {
	t.Helper()
	route, _, err := newPasskeyReferenceRoute(r.Client, r.Origin, r.ReferenceOrigin)
	if err != nil {
		t.Fatal("cannot construct verified fixture route", err)
	}
	return route
}

type passkeyDeleteTestTransport func(*http.Request) (*http.Response, error)

func (f passkeyDeleteTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type passkeyDeleteTestBody struct {
	io.Reader
	reads, closes int
}

func (b *passkeyDeleteTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *passkeyDeleteTestBody) Close() error               { b.closes++; return nil }
