package identitytest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestUsernameRenamePreservesOriginalWireAndExplicitRetry(t *testing.T) {
	// Inert custody proves transport, not proof authority or native rename.
	// The primary-owned Reference consumer proves the genuine public journey.
	input := usernameRenameTestRequest(t)
	input.IdentifierID = "identifier/Ü+?&=original"
	input.ExpectedIdentifierVersion = 9007199254740993
	input.ExpectedVerificationVersion = ^uint64(0) - 1
	input.Username = "  STRAẞE <Original>  "
	input.RequestKey = "!#$%&'*+-.^_`|~" + strings.Repeat("a", 241)
	if _, err := identity.NewIdempotencyKey([]byte(input.RequestKey)); err != nil || len(input.RequestKey) != 256 {
		t.Fatal("test must select the exact maximum-length native HTTP token key")
	}
	wire, err := usernameRenameBody(input)
	if err != nil {
		t.Fatal("original bounded rename intent was rejected")
	}
	route := usernameRenameTestRoute(t, input)
	cookie, err := originalRefreshCookie(input.Session, &route.endpoint)
	if err != nil {
		t.Fatal("original cookie custody was rejected")
	}
	var calls int
	var originalWire string
	client := &http.Client{Transport: usernameRenameTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		var fields map[string]json.RawMessage
		var got struct {
			ProofID                     string `json:"proofID"`
			IdentifierID                string `json:"identifierID"`
			ExpectedIdentifierVersion   uint64 `json:"expectedIdentifierVersion"`
			ExpectedVerificationVersion uint64 `json:"expectedVerificationVersion"`
			Username                    string `json:"username"`
		}
		if err != nil || json.Unmarshal(body, &fields) != nil || json.Unmarshal(body, &got) != nil || len(fields) != 5 || got.ProofID != input.ProofID || got.IdentifierID != input.IdentifierID || got.ExpectedIdentifierVersion != input.ExpectedIdentifierVersion || got.ExpectedVerificationVersion != input.ExpectedVerificationVersion || got.Username != input.Username || string(fields["expectedIdentifierVersion"]) != "9007199254740993" || string(fields["expectedVerificationVersion"]) != "18446744073709551614" {
			t.Error("rename changed the exact original proof, target, versions or username")
		}
		if r.Method != http.MethodPost || r.URL.String() != input.Origin+"/v1/username/update" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.GetBody != nil || r.ContentLength != int64(len(body)) || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
			t.Error("rename changed the bounded query-free non-replayable native POST")
		}
		if r.Host != "identity.example:8444" || r.Header.Get("Origin") != input.ReferenceOrigin || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || r.Header.Get("Idempotency-Key") != input.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
			t.Error("rename changed exact original origin, synchronizer or header-only native key")
		}
		cookies := r.Cookies()
		if len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].Value != cookie.Value || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
			t.Error("rename changed original cookie or added alternate authority")
		}
		if calls == 1 {
			originalWire = string(body)
		} else if string(body) != originalWire {
			t.Error("explicit rename retry changed original wire intent")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"changed":true,"commitOutcome":"committed"}`)), Request: r}, nil
	})}
	for range 2 {
		response, err := sendUsernameRename(t, t.Context(), client, route, input, cookie, wire)
		if err != nil || response == nil {
			t.Fatal("finite original rename request failed")
		}
		_ = response.Body.Close()
	}
	if calls != 2 || input.Username != "  STRAẞE <Original>  " || input.ExpectedIdentifierVersion != 9007199254740993 {
		t.Fatal("rename repeated automatically or modified borrowed intent")
	}
}

func TestIdentitytestUsernameRenamePreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 403, 404, 405, 408, 409, 421, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			input := usernameRenameTestRequest(t)
			route := usernameRenameTestRoute(t, input)
			cookie, _ := originalRefreshCookie(input.Session, &route.endpoint)
			wire, _ := usernameRenameBody(input)
			body := &usernameRenameTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
			original := &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://foreign.invalid/private"}, "Set-Cookie": {"synthetic-private-successor"}, "X-Csrf-Token": {"synthetic-private-proof"}, "Retry-After": {"7"}}, Body: body}
			var calls int
			client := &http.Client{Transport: usernameRenameTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				_ = r.Body.Close()
				original.Request = r
				return original, nil
			}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			t.Run("response lifetime", func(t *testing.T) {
				response, err := sendUsernameRename(t, t.Context(), client, route, input, cookie, wire)
				if err != nil || response != original || body.reads != 0 || body.closes != 0 || calls != 1 || response.Header.Get("Set-Cookie") != "synthetic-private-successor" || response.Header.Get("X-CSRF-Token") != "synthetic-private-proof" || response.Header.Get("Retry-After") != "7" {
					t.Fatal("rename consumed, replaced, reclassified or followed the native response")
				}
			})
			if body.reads != 0 || body.closes != 1 {
				t.Fatal("rename cleanup did not close the unread original body")
			}
		})
	}
}

func TestIdentitytestUsernameRenamePreservesExactLoopbackAuthority(t *testing.T) {
	input := usernameRenameTestRequest(t)
	input.ReferenceOrigin = input.Origin
	route := usernameRenameTestRoute(t, input)
	cookie, _ := originalRefreshCookie(input.Session, &route.endpoint)
	wire, _ := usernameRenameBody(input)
	var calls int
	client := &http.Client{Transport: usernameRenameTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		_ = r.Body.Close()
		if r.URL.String() != input.Origin+"/v1/username/update" || r.Host != "127.0.0.1:8443" || r.Header.Get("Origin") != input.Origin || r.GetBody != nil {
			t.Error("username changed the native exact-loopback authority or made the request replayable")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
	})}
	response, err := sendUsernameRename(t, t.Context(), client, route, input, cookie, wire)
	if err != nil || response == nil || calls != 1 {
		t.Fatal("native exact-loopback username authority was not supported")
	}
	_ = response.Body.Close()
}

func TestIdentitytestUsernameRenameRealHTTP1SuccessPreservesTransportForExactRetry(t *testing.T) {
	for _, explicitHTTP1 := range []bool{false, true} {
		t.Run(fmt.Sprint(explicitHTTP1), func(t *testing.T) {
			// These inert credentials exercise real verified TLS and transport
			// ownership; the Reference child proves native authority and mutation.
			input := usernameRenameTestRequest(t)
			wantWire, err := usernameRenameBody(input)
			if err != nil {
				t.Fatal("valid original rename intent was rejected")
			}
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				cookies := r.Cookies()
				if err != nil || string(body) != string(wantWire) || r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/username/update" || r.ProtoMajor != 1 ||
					r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != input.CSRF || r.Header.Get("Idempotency-Key") != input.RequestKey ||
					len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != adminRevokeAllTestCookie {
					t.Error("real rename changed original HTTP/1 intent, authority or custody")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"changed":true,"commitOutcome":"committed"}`)
			}))
			t.Cleanup(server.Close)
			transport := &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
			t.Cleanup(transport.CloseIdleConnections)
			if explicitHTTP1 {
				transport.Protocols = new(http.Protocols)
				transport.Protocols.SetHTTP1(true)
			}
			input.Client = &http.Client{Transport: transport}
			input.Origin, input.ReferenceOrigin = server.URL, server.URL
			input.Session = *adminRevokeAllTestFixture(t, server.URL, "__Host-identity", false)
			originalTLS, originalHTTP2, originalProtocols := transport.TLSClientConfig, transport.HTTP2, transport.Protocols
			originalNextProtos := append([]string(nil), originalTLS.NextProtos...)
			for range 2 {
				response, err := IdentitytestUsernameRename(t, t.Context(), input)
				if err != nil || response == nil {
					t.Fatal("real rename rejected the original transport or exact caller retry")
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || response.StatusCode != http.StatusOK || string(body) != `{"changed":true,"commitOutcome":"committed"}` || response.Request.GetBody != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("real rename lost its verified unread native success or enabled automatic replay")
				}
				if input.Client.Transport != transport || transport.TLSClientConfig != originalTLS || transport.HTTP2 != originalHTTP2 || transport.Protocols != originalProtocols || transport.ForceAttemptHTTP2 || len(transport.TLSNextProto) != 0 || !reflect.DeepEqual(originalTLS.NextProtos, originalNextProtos) {
					t.Fatal("real rename initialized or changed caller-owned protocol configuration")
				}
			}
			if calls.Load() != 2 {
				t.Fatal("real rename did not make exactly two caller-selected requests")
			}
		})
	}
}

func TestIdentitytestUsernameRenameRejectsHTTP2BeforeChangingOriginalTransport(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		configure func(*http.Transport)
	}{
		{"ForceAttemptHTTP2", func(transport *http.Transport) { transport.ForceAttemptHTTP2 = true }},
		{"HTTP1 and HTTP2", func(transport *http.Transport) {
			transport.Protocols = new(http.Protocols)
			transport.Protocols.SetHTTP1(true)
			transport.Protocols.SetHTTP2(true)
		}},
		{"HTTP2 only", func(transport *http.Transport) {
			transport.Protocols = new(http.Protocols)
			transport.Protocols.SetHTTP2(true)
		}},
		{"unencrypted HTTP2", func(transport *http.Transport) {
			transport.Protocols = new(http.Protocols)
			transport.Protocols.SetHTTP1(true)
			transport.Protocols.SetUnencryptedHTTP2(true)
		}},
		{"no HTTP1", func(transport *http.Transport) { transport.Protocols = new(http.Protocols) }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				_, _ = io.WriteString(w, `{}`)
			}))
			t.Cleanup(server.Close)
			transport := &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
			t.Cleanup(transport.CloseIdleConnections)
			scenario.configure(transport)
			input := usernameRenameTestRequest(t)
			input.Client = &http.Client{Transport: transport}
			input.Origin, input.ReferenceOrigin = server.URL, server.URL
			input.Session = *adminRevokeAllTestFixture(t, server.URL, "__Host-identity", false)
			originalTLS, originalHTTP2, originalProtocols := transport.TLSClientConfig, transport.HTTP2, transport.Protocols
			originalForce := transport.ForceAttemptHTTP2
			originalNextProtos := append([]string(nil), originalTLS.NextProtos...)
			var originalProtocolValue http.Protocols
			if originalProtocols != nil {
				originalProtocolValue = *originalProtocols
			}
			response, err := IdentitytestUsernameRename(t, t.Context(), input)
			if response != nil {
				_ = response.Body.Close()
			}
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
				t.Error("HTTP2 opt-in rename was not rejected before transport initialization or network IO")
			}
			if input.Client.Transport != transport || transport.TLSClientConfig != originalTLS || transport.HTTP2 != originalHTTP2 || transport.Protocols != originalProtocols || transport.ForceAttemptHTTP2 != originalForce || len(transport.TLSNextProto) != 0 || !reflect.DeepEqual(originalTLS.NextProtos, originalNextProtos) || originalProtocols != nil && *originalProtocols != originalProtocolValue {
				t.Error("rejected rename changed caller-owned HTTP2, TLS or protocol configuration")
			}
		})
	}
}

func TestIdentitytestUsernameRenameRejectsInvalidInputsBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*UsernameRenameRequest)
	}{
		{"no client", func(r *UsernameRenameRequest) { r.Client = nil }},
		{"no transport", func(r *UsernameRenameRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *UsernameRenameRequest) {
			r.Client.Transport = usernameRenameTestTransport(func(*http.Request) (*http.Response, error) {
				t.Error("invalid public rename reached custom IO")
				return nil, errors.New("synthetic-private-transport")
			})
		}},
		{"no TLS config", func(r *UsernameRenameRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig = nil }},
		{"unverified TLS", func(r *UsernameRenameRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *UsernameRenameRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{"foreign TLS identity", func(r *UsernameRenameRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "private.invalid"
		}},
		{"ambient proxy", func(r *UsernameRenameRequest) { r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment }},
		{"custom dial", func(r *UsernameRenameRequest) {
			r.Client.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
				t.Error("invalid public rename reached custom dial")
				return nil, errors.New("synthetic-private-dial")
			}
		}},
		{"foreign origin", func(r *UsernameRenameRequest) { r.Origin = "https://private.invalid:8443" }},
		{"different cookie origin", func(r *UsernameRenameRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"HTTP origin", func(r *UsernameRenameRequest) { r.Origin = "http://127.0.0.1:8443" }},
		{"origin credentials", func(r *UsernameRenameRequest) { r.Origin = "https://private@127.0.0.1:8443" }},
		{"origin path", func(r *UsernameRenameRequest) { r.Origin += "/" }},
		{"origin query", func(r *UsernameRenameRequest) { r.Origin += "?private=1" }},
		{"origin fragment", func(r *UsernameRenameRequest) { r.Origin += "#private" }},
		{"noncanonical port", func(r *UsernameRenameRequest) { r.Origin = "https://127.0.0.1:08443" }},
		{"missing Reference origin", func(r *UsernameRenameRequest) { r.ReferenceOrigin = "" }},
		{"different loopback Reference origin", func(r *UsernameRenameRequest) { r.ReferenceOrigin = "https://127.0.0.1:9444" }},
		{"Reference origin path", func(r *UsernameRenameRequest) { r.ReferenceOrigin += "/" }},
		{"unadopted session", func(r *UsernameRenameRequest) { r.Session = SessionFixture{} }},
		{"expired session", func(r *UsernameRenameRequest) {
			r.Session = *adminRevokeAllTestFixture(t, r.Origin, "__Host-identity", true)
		}},
		{"missing CSRF", func(r *UsernameRenameRequest) { r.CSRF = "" }},
		{"bad CSRF", func(r *UsernameRenameRequest) { r.CSRF = "synthetic-private-csrf" }},
		{"missing key", func(r *UsernameRenameRequest) { r.RequestKey = "" }},
		{"oversized key", func(r *UsernameRenameRequest) { r.RequestKey = strings.Repeat("a", 257) }},
		{"key space", func(r *UsernameRenameRequest) { r.RequestKey = "private key" }},
		{"key comma", func(r *UsernameRenameRequest) { r.RequestKey = "private,key" }},
		{"key Unicode", func(r *UsernameRenameRequest) { r.RequestKey = "privaté" }},
		{"key newline", func(r *UsernameRenameRequest) { r.RequestKey = "private\n" }},
		{"missing proof", func(r *UsernameRenameRequest) { r.ProofID = "" }},
		{"short proof", func(r *UsernameRenameRequest) { r.ProofID = strings.Repeat("a", 21) }},
		{"oversized proof", func(r *UsernameRenameRequest) { r.ProofID = strings.Repeat("a", 129) }},
		{"proof space", func(r *UsernameRenameRequest) { r.ProofID = strings.Repeat("a", 21) + " " }},
		{"proof Unicode", func(r *UsernameRenameRequest) { r.ProofID = strings.Repeat("a", 21) + "é" }},
		{"proof DEL", func(r *UsernameRenameRequest) { r.ProofID = strings.Repeat("a", 21) + "\x7f" }},
		{"missing identifier", func(r *UsernameRenameRequest) { r.IdentifierID = "" }},
		{"identifier space", func(r *UsernameRenameRequest) { r.IdentifierID = " private" }},
		{"identifier invalid UTF8", func(r *UsernameRenameRequest) { r.IdentifierID = "private\xff" }},
		{"oversized identifier", func(r *UsernameRenameRequest) { r.IdentifierID = strings.Repeat("é", 65) }},
		{"zero identifier version", func(r *UsernameRenameRequest) { r.ExpectedIdentifierVersion = 0 }},
		{"overflow identifier version", func(r *UsernameRenameRequest) { r.ExpectedIdentifierVersion = ^uint64(0) }},
		{"zero verification version", func(r *UsernameRenameRequest) { r.ExpectedVerificationVersion = 0 }},
		{"overflow verification version", func(r *UsernameRenameRequest) { r.ExpectedVerificationVersion = ^uint64(0) }},
		{"missing username", func(r *UsernameRenameRequest) { r.Username = "" }},
		{"oversized username", func(r *UsernameRenameRequest) { r.Username = strings.Repeat("é", 65) }},
		{"username invalid UTF8", func(r *UsernameRenameRequest) { r.Username = "private\xff" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := usernameRenameTestRequest(t)
			test.change(&request)
			response, err := IdentitytestUsernameRename(t, t.Context(), request)
			var invalid identity.InvalidInputError
			var conflict identity.ConflictError
			if response != nil || err == nil || (!errors.As(err, &invalid) && !errors.As(err, &conflict)) || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), request.Origin) {
				t.Fatal("invalid rename reached IO or disclosed private intent")
			}
		})
	}
}

func TestIdentitytestUsernameRenameValidatesShapeWithoutNormalizingPolicy(t *testing.T) {
	for _, username := range []string{" ", "\x00", "é", "Straße", "STRASSE", strings.Repeat("é", 64)} {
		request := usernameRenameTestRequest(t)
		request.Username = username
		request.ProofID = strings.Repeat("!", 128)
		request.IdentifierID = strings.Repeat("é", 64)
		request.ExpectedIdentifierVersion = 1
		request.ExpectedVerificationVersion = ^uint64(0) - 1
		wire, err := usernameRenameBody(request)
		var got struct{ Username string }
		if err != nil || json.Unmarshal(wire, &got) != nil || got.Username != username {
			t.Fatal("rename normalized original bytes or imposed native username policy")
		}
	}
}

func TestIdentitytestUsernameRenameLifetimeAndUncertainIO(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestUsernameRename(owner, context.Background(), UsernameRenameRequest{}); response != nil || err == nil {
			t.Fatal("rename accepted missing lifecycle owner")
		}
	}
	if response, err := IdentitytestUsernameRename(t, nil, UsernameRenameRequest{}); response != nil || err == nil {
		t.Fatal("rename accepted missing context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestUsernameRename(t, ctx, UsernameRenameRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("rename lost original cancellation")
	}
	request := usernameRenameTestRequest(t)
	route, transport, err := newUsernameRenameRoute(request.Client, request.Origin, request.ReferenceOrigin)
	if err != nil {
		t.Fatal("bounded rename route was rejected")
	}
	request.Client.Timeout = time.Second
	request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
	var response *http.Response
	body := &usernameRenameTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
	t.Run("bounded response lifetime", func(t *testing.T) {
		ctx, cancel, client := newLoginClient(t, t.Context(), request.Client, transport)
		defer cancel()
		client.Jar = nil
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || client.Timeout != time.Second || client.Transport == request.Client.Transport || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
			t.Fatal("rename lost bounded isolated IO or no-redirect policy")
		}
		client.Transport = usernameRenameTestTransport(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			return &http.Response{StatusCode: 503, Header: make(http.Header), Body: body, Request: r}, nil
		})
		wire, _ := usernameRenameBody(request)
		cookie, _ := originalRefreshCookie(request.Session, &route.endpoint)
		response, err = sendUsernameRename(t, ctx, client, route, request, cookie, wire)
		if err != nil || response == nil || body.reads != 0 || body.closes != 0 || response.Request.Context().Err() != nil {
			t.Fatal("rename consumed its response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil || body.closes != 1 || body.reads != 0 {
		t.Fatal("rename cleanup failed to cancel IO and close its unread body")
	}
	var calls int
	client := &http.Client{Transport: usernameRenameTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		_ = r.Body.Close()
		return nil, errors.New("synthetic-private-transport-detail")
	})}
	wire, _ := usernameRenameBody(request)
	cookie, _ := originalRefreshCookie(request.Session, &route.endpoint)
	response, err = sendUsernameRename(t, t.Context(), client, route, request, cookie, wire)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || calls != 1 || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), request.Origin) {
		t.Fatal("uncertain rename retried, acknowledged rollback or disclosed transport detail")
	}
	var expired UsernameRenameRequest
	t.Run("fixture lifetime", func(t *testing.T) { expired = usernameRenameTestRequest(t) })
	if response, err := IdentitytestUsernameRename(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("rename accepted a cleaned-up original fixture")
	}
}

func TestIdentitytestUsernameRenameRedactsCustody(t *testing.T) {
	request := UsernameRenameRequest{Origin: "synthetic-private-origin", ReferenceOrigin: "synthetic-private-reference", CSRF: "synthetic-private-csrf", RequestKey: "synthetic-private-key", ProofID: "synthetic-private-proof", IdentifierID: "synthetic-private-identifier", Username: "synthetic-private-name"}
	for _, value := range []any{request, &request} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if printed := fmt.Sprintf(format, value); strings.Contains(printed, "private") || !strings.Contains(printed, "REDACTED") {
				t.Fatal("rename formatting disclosed private custody")
			}
		}
		if body, err := json.Marshal(value); err == nil || strings.Contains(string(body), "private") || strings.Contains(err.Error(), "private") {
			t.Fatal("rename allowed implicit private JSON export")
		}
		body, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText()
		if err == nil || strings.Contains(string(body), "private") || strings.Contains(err.Error(), "private") {
			t.Fatal("rename allowed implicit private text export")
		}
	}
	if body, err := json.Marshal(map[UsernameRenameRequest]int{request: 1}); err == nil || strings.Contains(string(body), "private") || strings.Contains(err.Error(), "private") {
		t.Fatal("rename map-key export disclosed private intent")
	}
}

func usernameRenameTestRequest(t testing.TB) UsernameRenameRequest {
	t.Helper()
	const origin = "https://127.0.0.1:8443"
	return UsernameRenameRequest{
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}},
		Origin: origin, ReferenceOrigin: "https://identity.example:8444", Session: *adminRevokeAllTestFixture(t, origin, "__Host-identity", false),
		CSRF: adminRevokeAllTestProof, RequestKey: "m39-username-rename-original", ProofID: "AAAAAAAAAAAAAAAAAAAAAQ", IdentifierID: "original-identifier",
		ExpectedIdentifierVersion: 7, ExpectedVerificationVersion: 3, Username: "Original-Name",
	}
}

func usernameRenameTestRoute(t testing.TB, input UsernameRenameRequest) passkeyReferenceRoute {
	t.Helper()
	route, _, err := newUsernameRenameRoute(input.Client, input.Origin, input.ReferenceOrigin)
	if err != nil {
		t.Fatal("cannot construct verified rename route")
	}
	return route
}

type usernameRenameTestTransport func(*http.Request) (*http.Response, error)

func (f usernameRenameTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type usernameRenameTestBody struct {
	io.Reader
	reads, closes int
}

func (b *usernameRenameTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *usernameRenameTestBody) Close() error               { b.closes++; return nil }
