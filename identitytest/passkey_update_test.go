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
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestIdentitytestPasskeyUpdateSendsOriginalOptionsAndComplete(t *testing.T) {
	for _, phase := range []string{"options", "complete"} {
		t.Run(phase, func(t *testing.T) {
			input := passkeyUpdateTestRequest(t)
			input.ExpectedVersion = 9007199254740993
			input.Name = "  Original <display> café  "
			origin, _ := url.Parse(input.Origin)
			originalJar := input.Client.Jar
			cookie := passkeyUpdateTestCookie(t, input, origin)
			var calls int
			var originalWire string
			var bodies []*passkeyUpdateTestBody
			client := &http.Client{Transport: passkeyUpdateTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				wire, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.URL.String() != input.Origin+"/v1/passkey/update" || r.URL.RawQuery != "" || r.GetBody != nil || r.ContentLength != int64(len(wire)) {
					t.Error("rename changed the native POST or made it replayable")
				}
				var fields map[string]json.RawMessage
				var got struct {
					Phase           string          `json:"phase"`
					ReferenceID     string          `json:"referenceID"`
					ExpectedVersion uint64          `json:"expectedVersion"`
					Name            string          `json:"name"`
					CeremonyID      string          `json:"ceremonyID"`
					Response        json.RawMessage `json:"response"`
				}
				count := 4
				if phase == "complete" {
					count = 6
				}
				if json.Unmarshal(wire, &fields) != nil || json.Unmarshal(wire, &got) != nil || len(fields) != count || got.Phase != phase || got.ReferenceID != input.ReferenceID || got.ExpectedVersion != input.ExpectedVersion || got.Name != input.Name || string(fields["expectedVersion"]) != "9007199254740993" {
					t.Error("rename changed original intent or native phase/version shape")
				}
				if phase == "complete" {
					var supplied, sent any
					if json.Unmarshal(input.Response, &supplied) != nil || json.Unmarshal(got.Response, &sent) != nil || !reflect.DeepEqual(supplied, sent) || got.CeremonyID != input.CeremonyID {
						t.Error("completion replaced caller-provided ceremony or assertion JSON")
					}
				} else if fields["ceremonyID"] != nil || fields["response"] != nil {
					t.Error("options invented completion input")
				}
				if calls == 1 {
					originalWire = string(wire)
				} else if string(wire) != originalWire {
					t.Error("caller-selected retry rebuilt original intent")
				}
				if r.Host != "identity.example:8444" || r.Header.Get("Origin") != input.ReferenceOrigin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || r.Header.Get("Idempotency-Key") != input.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("rename changed exact original Origin, CSRF or header-only key")
				}
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != "synthetic-passkey-original-cookie" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("rename changed original cookie or added alternate authority")
				}
				body := &passkeyUpdateTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
				bodies = append(bodies, body)
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"X-Csrf-Token": {"synthetic-native-proof"}}, Body: body, Request: r}, nil
			})}
			for range 2 {
				wire := passkeyUpdateTestWire(t, phase, input)
				response, err := sendPasskeyUpdatePOST(t, t.Context(), client, passkeyUpdateTestRoute(t, input), input.CSRF, input.RequestKey, cookie, wire)
				body := bodies[len(bodies)-1]
				if err != nil || response == nil || response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || body.reads != 0 || body.closes != 0 {
					t.Fatal("rename consumed or interpreted the native uncertain response")
				}
				_ = response.Body.Close()
			}
			foreign := originalJar.(*passkeyUpdateTestJar)
			if calls != 2 || client.Jar != nil || input.Client.Jar != originalJar || foreign.reads != 0 || foreign.writes != 0 {
				t.Fatal("rename automatically retried or replaced original cookie custody")
			}
		})
	}
}

func TestIdentitytestPasskeyUpdatePreservesNativeResponsesWithoutRedirect(t *testing.T) {
	for _, phase := range []string{"options", "complete"} {
		for _, status := range []int{200, 400, 401, 403, 409, 429, 503, 302, 303, 307, 308} {
			t.Run(fmt.Sprintf("%s/%d", phase, status), func(t *testing.T) {
				input := passkeyUpdateTestRequest(t)
				origin, _ := url.Parse(input.Origin)
				var calls, redirects int
				input.Client.Timeout = time.Second
				input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
				originalTransport, originalJar := input.Client.Transport, input.Client.Jar
				ctx, cancel, client := newLoginClient(t, t.Context(), input.Client, originalTransport.(*http.Transport))
				defer cancel()
				client.Jar = nil
				cookie := passkeyUpdateTestCookie(t, input, origin)
				body := &passkeyUpdateTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
				var native *http.Response
				// As in the existing keyed-cookie tests, injection is confined to the
				// already-validated private send seam, never a public transport API.
				client.Transport = passkeyUpdateTestTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					cookies := r.Cookies()
					if len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].Value != cookie.Value {
						t.Error("rename selected caller jar cookies instead of the original adopted fixture")
					}
					_ = r.Body.Close()
					native = &http.Response{StatusCode: status, Header: http.Header{
						"Location": {input.Origin + "/other"}, "X-Csrf-Token": {"synthetic-native-proof"},
						"Set-Cookie": {"__Host-identity=synthetic-native-successor; Path=/; HttpOnly; Secure; SameSite=Lax", "__Host-identity_csrf=synthetic-native-csrf; Path=/; Secure; SameSite=Lax"},
					}, Body: body, Request: r}
					return native, nil
				})
				response, err := sendPasskeyUpdatePOST(t, ctx, client, passkeyUpdateTestRoute(t, input), input.CSRF, input.RequestKey, cookie, passkeyUpdateTestWire(t, phase, input))
				if err != nil || response != native || body.reads != 0 || body.closes != 0 || response.StatusCode != status || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || len(response.Cookies()) != 2 {
					t.Fatal("rename reclassified or consumed native response custody")
				}
				_ = response.Body.Close()
				foreign := originalJar.(*passkeyUpdateTestJar)
				if calls != 1 || redirects != 0 || input.Client.Transport != originalTransport || input.Client.Jar != originalJar || input.Client.Timeout != time.Second || client.Timeout != time.Second || client.Jar != nil || foreign.reads != 0 || foreign.writes != 0 {
					t.Fatal("rename followed redirect, retried or changed borrowed client/jar ownership")
				}
				if current := passkeyUpdateTestCookie(t, input, origin); !reflect.DeepEqual(current, cookie) || input.CSRF != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
					t.Fatal("rename adopted response cookie or synchronizer custody")
				}
			})
		}
	}
}

func TestIdentitytestPasskeyUpdateRejectsInvalidInputBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*PasskeyUpdateCompleteRequest)
	}{
		{"no client", func(r *PasskeyUpdateCompleteRequest) { r.Client = nil }},
		{"no fixture", func(r *PasskeyUpdateCompleteRequest) { r.Session = SessionFixture{} }},
		{"no transport", func(r *PasskeyUpdateCompleteRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *PasskeyUpdateCompleteRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *PasskeyUpdateCompleteRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"foreign origin", func(r *PasskeyUpdateCompleteRequest) { r.Origin = "https://private.invalid:443" }},
		{"foreign fixture origin", func(r *PasskeyUpdateCompleteRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"origin path", func(r *PasskeyUpdateCompleteRequest) { r.Origin += "/" }},
		{"missing RP origin", func(r *PasskeyUpdateCompleteRequest) { r.ReferenceOrigin = "" }},
		{"IP RP origin", func(r *PasskeyUpdateCompleteRequest) { r.ReferenceOrigin = r.Origin }},
		{"no CSRF", func(r *PasskeyUpdateCompleteRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *PasskeyUpdateCompleteRequest) { r.CSRF = "synthetic-private-CSRF" }},
		{"no key", func(r *PasskeyUpdateCompleteRequest) { r.RequestKey = "" }},
		{"long key", func(r *PasskeyUpdateCompleteRequest) { r.RequestKey = strings.Repeat("a", 257) }},
		{"invalid key", func(r *PasskeyUpdateCompleteRequest) { r.RequestKey = "synthetic private key" }},
		{"no reference", func(r *PasskeyUpdateCompleteRequest) { r.ReferenceID = "" }},
		{"long reference", func(r *PasskeyUpdateCompleteRequest) { r.ReferenceID = strings.Repeat("a", 129) }},
		{"control reference", func(r *PasskeyUpdateCompleteRequest) { r.ReferenceID = "original\nreference" }},
		{"invalid UTF8 reference", func(r *PasskeyUpdateCompleteRequest) { r.ReferenceID = string([]byte{0xff}) }},
		{"zero version", func(r *PasskeyUpdateCompleteRequest) { r.ExpectedVersion = 0 }},
		{"overflow version", func(r *PasskeyUpdateCompleteRequest) { r.ExpectedVersion = ^uint64(0) }},
		{"no name", func(r *PasskeyUpdateCompleteRequest) { r.Name = "" }},
		{"whitespace name", func(r *PasskeyUpdateCompleteRequest) { r.Name = " \u00a0\u2003 " }},
		{"long name", func(r *PasskeyUpdateCompleteRequest) { r.Name = strings.Repeat("é", 65) }},
		{"control name", func(r *PasskeyUpdateCompleteRequest) { r.Name = "original\u0085name" }},
		{"invalid UTF8 name", func(r *PasskeyUpdateCompleteRequest) { r.Name = string([]byte{0xff}) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := passkeyUpdateTestRequest(t)
			test.change(&input)
			assertPasskeyUpdateInvalid(t, func() (*http.Response, error) { return IdentitytestPasskeyUpdateComplete(t, t.Context(), input) })
			assertPasskeyUpdateInvalid(t, func() (*http.Response, error) {
				return IdentitytestPasskeyUpdateOptions(t, t.Context(), passkeyUpdateTestOptions(input))
			})
		})
	}
	for _, test := range []struct {
		name   string
		change func(*PasskeyUpdateCompleteRequest)
	}{
		{"no ceremony", func(r *PasskeyUpdateCompleteRequest) { r.CeremonyID = "" }},
		{"noncanonical ceremony", func(r *PasskeyUpdateCompleteRequest) { r.CeremonyID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"invalid ceremony", func(r *PasskeyUpdateCompleteRequest) { r.CeremonyID = "synthetic-private-ceremony" }},
		{"no assertion", func(r *PasskeyUpdateCompleteRequest) { r.Response = nil }},
		{"null assertion", func(r *PasskeyUpdateCompleteRequest) { r.Response = json.RawMessage(`null`) }},
		{"array assertion", func(r *PasskeyUpdateCompleteRequest) { r.Response = json.RawMessage(`[]`) }},
		{"string assertion", func(r *PasskeyUpdateCompleteRequest) { r.Response = json.RawMessage(`"{}"`) }},
		{"malformed assertion", func(r *PasskeyUpdateCompleteRequest) { r.Response = json.RawMessage(`{"broken":`) }},
		{"trailing assertion", func(r *PasskeyUpdateCompleteRequest) { r.Response = json.RawMessage(`{} {}`) }},
		{"invalid UTF8 assertion", func(r *PasskeyUpdateCompleteRequest) { r.Response = json.RawMessage("{\"x\":\"\xff\"}") }},
		{"oversized assertion", func(r *PasskeyUpdateCompleteRequest) {
			r.Response = json.RawMessage(`{"x":"` + strings.Repeat("x", 262137) + `"}`)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := passkeyUpdateTestRequest(t)
			test.change(&input)
			assertPasskeyUpdateInvalid(t, func() (*http.Response, error) { return IdentitytestPasskeyUpdateComplete(t, t.Context(), input) })
		})
	}
}

func TestIdentitytestPasskeyUpdateAcceptsNativeIntentBounds(t *testing.T) {
	for _, version := range []uint64{1, 9007199254740993, ^uint64(0) - 1} {
		for _, name := range []string{"a", "  café  ", strings.Repeat("é", 64)} {
			input := passkeyUpdateTestRequest(t)
			input.ExpectedVersion, input.Name = version, name
			input.ReferenceID = strings.Repeat("é", 64)
			// A shape-only object is deliberately not a generated WebAuthn proof.
			input.Response = json.RawMessage(`{"opaque":"` + strings.Repeat("<", 262131) + `"}`)
			if len(input.Response) != 262144 {
				t.Fatal("assertion boundary fixture has the wrong length")
			}
			_ = passkeyUpdateTestWire(t, "options", input)
			wire := passkeyUpdateTestWire(t, "complete", input)
			var fields map[string]json.RawMessage
			if json.Unmarshal(wire, &fields) != nil || len(fields["response"]) != 262144 {
				t.Fatal("encoding expanded the caller's assertion beyond its native byte bound")
			}
		}
	}
}

func TestIdentitytestPasskeyUpdateRequiresTestAndContextOwnership(t *testing.T) {
	input := passkeyUpdateTestRequest(t)
	for _, phase := range []string{"options", "complete"} {
		call := func(owner testing.TB, ctx context.Context) (*http.Response, error) {
			if phase == "options" {
				return IdentitytestPasskeyUpdateOptions(owner, ctx, passkeyUpdateTestOptions(input))
			}
			return IdentitytestPasskeyUpdateComplete(owner, ctx, input)
		}
		var absent *testing.T
		for _, owner := range []testing.TB{nil, absent} {
			assertPasskeyUpdateInvalid(t, func() (*http.Response, error) { return call(owner, t.Context()) })
		}
		assertPasskeyUpdateInvalid(t, func() (*http.Response, error) { return call(t, nil) })
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if response, err := call(t, ctx); response != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("rename lost original cancellation")
		}
		ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		if response, err := call(t, ctx); response != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("rename lost original expired deadline")
		}
	}
}

func TestIdentitytestPasskeyUpdateRejectsClosedAndExpiredOriginalFixture(t *testing.T) {
	for _, closed := range []bool{false, true} {
		input := passkeyUpdateTestRequest(t)
		if closed {
			input.Session.state.close()
		} else {
			input.Session.state.mu.Lock()
			input.Session.state.cookie.MaxAge = 60
			input.Session.state.cookie.Expires = time.Now().Add(-time.Minute)
			input.Session.state.mu.Unlock()
		}
		for _, phase := range []string{"options", "complete"} {
			var response *http.Response
			var err error
			if phase == "options" {
				response, err = IdentitytestPasskeyUpdateOptions(t, t.Context(), passkeyUpdateTestOptions(input))
			} else {
				response, err = IdentitytestPasskeyUpdateComplete(t, t.Context(), input)
			}
			var conflict identity.ConflictError
			if response != nil || !errors.As(err, &conflict) {
				t.Fatal("rename reused closed or expired original cookie custody")
			}
		}
	}
}

func TestIdentitytestPasskeyUpdateResponseCleanupAndDeadline(t *testing.T) {
	var response *http.Response
	body := &passkeyUpdateTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
	t.Run("bounded response lifetime", func(t *testing.T) {
		input := passkeyUpdateTestRequest(t)
		origin, _ := url.Parse(input.Origin)
		parent, stop := context.WithTimeout(context.Background(), time.Second)
		t.Cleanup(stop)
		ctx, _, client := newLoginClient(t, parent, input.Client, input.Client.Transport.(*http.Transport))
		client.Jar = nil
		cookie := passkeyUpdateTestCookie(t, input, origin)
		client.Transport = passkeyUpdateTestTransport(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: body, Request: r}, nil
		})
		var err error
		response, err = sendPasskeyUpdatePOST(t, ctx, client, passkeyUpdateTestRoute(t, input), input.CSRF, input.RequestKey, cookie, passkeyUpdateTestWire(t, "complete", input))
		if err != nil || response == nil || response.Request.Context().Err() != nil || body.reads != 0 || body.closes != 0 {
			t.Fatal("rename ended or consumed native response before handoff")
		}
		want, _ := parent.Deadline()
		got, bounded := response.Request.Context().Deadline()
		if !bounded || !got.Equal(want) {
			t.Fatal("rename extended the original response deadline")
		}
	})
	if response == nil || response.Request.Context().Err() == nil || body.closes != 1 || body.reads != 0 {
		t.Fatal("test cleanup did not close unread native response and cancel IO")
	}
}

func TestIdentitytestPasskeyUpdateSanitizesUncertainIOWithoutRetry(t *testing.T) {
	for _, phase := range []string{"options", "complete"} {
		input := passkeyUpdateTestRequest(t)
		origin, _ := url.Parse(input.Origin)
		var calls int
		client := &http.Client{Transport: passkeyUpdateTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			_ = r.Body.Close()
			return nil, errors.New("synthetic-private-transport-error")
		})}
		response, err := sendPasskeyUpdatePOST(t, t.Context(), client, passkeyUpdateTestRoute(t, input), input.CSRF, input.RequestKey, passkeyUpdateTestCookie(t, input, origin), passkeyUpdateTestWire(t, phase, input))
		var unavailable identity.UnavailableError
		if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
			t.Fatal("uncertain rename IO was accepted, replayed or disclosed")
		}
	}
}

func TestIdentitytestPasskeyUpdateRequestRedactsCustody(t *testing.T) {
	input := passkeyUpdateTestRequest(t)
	input.Origin, input.ReferenceOrigin, input.CSRF, input.RequestKey = "synthetic-private-origin", "synthetic-private-rp", "synthetic-private-csrf", "synthetic-private-key"
	input.ReferenceID, input.Name, input.CeremonyID, input.Response = "synthetic-private-reference", "synthetic-private-name", "synthetic-private-ceremony", json.RawMessage(`{"synthetic-private":"assertion"}`)
	options := passkeyUpdateTestOptions(input)
	for _, value := range []any{input, &input, options, &options} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") {
				t.Fatal("rename formatting disclosed borrowed custody or intent")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("rename JSON export disclosed borrowed custody or assertion")
		}
		text := value.(interface{ MarshalText() ([]byte, error) })
		if data, err := text.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("rename text export disclosed borrowed custody or assertion")
		}
	}
}

func passkeyUpdateTestRequest(t testing.TB) PasskeyUpdateCompleteRequest {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	origin, _ := url.Parse("https://127.0.0.1:8443")
	jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-foreign-current-cookie", Path: "/", Secure: true, HttpOnly: true}, {Name: "__Host-identity_device", Value: "synthetic-foreign-companion", Path: "/", Secure: true}})
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("could not create ordinary fixture policy")
	}
	cookie, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("could not obtain ordinary fixture attributes")
	}
	cookie.Value, cookie.MaxAge, cookie.Expires = "synthetic-passkey-original-cookie", 0, time.Time{}
	// This inert adoption tests client custody only, not signin or authority.
	fixture, err := NewSessionFixture(t, &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {cookie.String()}}, Request: &http.Request{URL: origin}, TLS: &tls.ConnectionState{HandshakeComplete: true}}, policy)
	if err != nil {
		t.Fatal("could not adopt synthetic ordinary fixture")
	}
	return PasskeyUpdateCompleteRequest{
		Client: &http.Client{Jar: &passkeyUpdateTestJar{jar: jar}, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}},
		Origin: origin.String(), ReferenceOrigin: "https://identity.example:8444", Session: fixture, CSRF: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", RequestKey: "original-passkey-update",
		ReferenceID: "original-reference", ExpectedVersion: 7, Name: "Original key",
		CeremonyID: "AQEBAQEBAQEBAQEBAQEBAQ", Response: json.RawMessage(` {"opaque":"caller-provided","response":{"data":"unchanged"}} `),
	}
}

func passkeyUpdateTestOptions(r PasskeyUpdateCompleteRequest) PasskeyUpdateOptionsRequest {
	return PasskeyUpdateOptionsRequest{Client: r.Client, Origin: r.Origin, ReferenceOrigin: r.ReferenceOrigin, Session: r.Session,
		CSRF: r.CSRF, RequestKey: r.RequestKey, ReferenceID: r.ReferenceID, ExpectedVersion: r.ExpectedVersion, Name: r.Name}
}

func passkeyUpdateTestRoute(t testing.TB, r PasskeyUpdateCompleteRequest) passkeyReferenceRoute {
	t.Helper()
	route, _, err := newPasskeyReferenceRoute(r.Client, r.Origin, r.ReferenceOrigin)
	if err != nil {
		t.Fatal("cannot construct verified fixture route", err)
	}
	return route
}

func passkeyUpdateTestCookie(t testing.TB, input PasskeyUpdateCompleteRequest, origin *url.URL) http.Cookie {
	t.Helper()
	cookie, err := originalRefreshCookie(input.Session, origin)
	if err != nil {
		t.Fatal("could not select original adopted cookie")
	}
	return cookie
}

func passkeyUpdateTestWire(t testing.TB, phase string, input PasskeyUpdateCompleteRequest) []byte {
	t.Helper()
	var wire []byte
	var err error
	if phase == "options" {
		wire, err = passkeyUpdateOptionsBody(passkeyUpdateTestOptions(input))
	} else {
		wire, err = passkeyUpdateCompleteBody(input)
	}
	if err != nil {
		t.Fatal("valid native rename intent rejected")
	}
	return wire
}

func assertPasskeyUpdateInvalid(t testing.TB, call func() (*http.Response, error)) {
	t.Helper()
	response, err := call()
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("invalid rename input reached IO or returned a non-input outcome")
	}
	if strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("rename validation disclosed borrowed custody")
	}
}

type passkeyUpdateTestTransport func(*http.Request) (*http.Response, error)

func (f passkeyUpdateTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type passkeyUpdateTestBody struct {
	io.Reader
	reads, closes int
}

func (b *passkeyUpdateTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *passkeyUpdateTestBody) Close() error               { b.closes++; return nil }

type passkeyUpdateTestJar struct {
	jar           http.CookieJar
	reads, writes int
}

func (j *passkeyUpdateTestJar) Cookies(u *url.URL) []*http.Cookie {
	j.reads++
	return j.jar.Cookies(u)
}

func (j *passkeyUpdateTestJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.writes++
	j.jar.SetCookies(u, cookies)
}
