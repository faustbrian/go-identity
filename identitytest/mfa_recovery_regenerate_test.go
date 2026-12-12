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

func TestIdentitytestMFARecoveryRegenerateSendsExactOriginalIntent(t *testing.T) {
	input := mfaRegenerateTestRequest(t)
	origin, _ := url.Parse(input.Origin)
	cookie, err := originalRefreshCookie(input.Session, origin)
	if err != nil {
		t.Fatal("could not select original fixture cookie")
	}
	var calls int
	var firstWire string
	client := &http.Client{Transport: mfaRegenerateTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		wire, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil || r.Method != http.MethodPost || r.URL.String() != input.Origin+"/v1/mfa/recovery-regenerate" || r.URL.ForceQuery || r.GetBody != nil || r.ContentLength != int64(len(wire)) || len(r.Trailer) != 0 {
			t.Error("regeneration changed the fixed native POST or enabled replay")
		}
		var got map[string]string
		want := map[string]string{"commandID": input.CommandID, "proofID": input.ProofID}
		if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) {
			t.Error("regeneration changed original command/proof or added selectors")
		}
		if calls == 1 {
			firstWire = string(wire)
		} else if string(wire) != firstWire {
			t.Error("caller-selected repeated request changed original intent")
		}
		if r.Header.Get("Origin") != input.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Origin")) != 1 {
			t.Error("regeneration changed exact Origin or native synchronizer")
		}
		cookies := r.Cookies()
		if len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].Value != cookie.Value || r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-API-Key") != "" {
			t.Error("regeneration replaced original cookie or added alternate authority/key")
		}
		return &http.Response{StatusCode: 409, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"native":"unparsed"}`)), Request: r}, nil
	})}
	for range 2 {
		body, err := mfaRecoveryRegenerateBody(input)
		if err != nil {
			t.Fatal("valid native command and proof rejected")
		}
		response, err := sendMFARecoveryRegenerate(t, t.Context(), client, origin, input.CSRF, cookie, body)
		if err != nil || response == nil || response.StatusCode != 409 {
			t.Fatal("regeneration interpreted native original-command conflict")
		}
		_ = response.Body.Close()
	}
	if calls != 2 {
		t.Fatal("regeneration automatically retried")
	}
}

func TestIdentitytestMFARecoveryRegeneratePreservesUnreadNativeResponsesAndCustody(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 409, 421, 429, 503, 301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			input := mfaRegenerateTestRequest(t)
			origin, _ := url.Parse(input.Origin)
			cookie, err := originalRefreshCookie(input.Session, origin)
			if err != nil {
				t.Fatal("could not select original fixture cookie")
			}
			foreign := input.Client.Jar.(*mfaRegenerateTestJar)
			before := foreign.jar.Cookies(origin)
			var redirects, calls int
			input.Client.Timeout = time.Second
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := input.Client.Transport, input.Client.Jar
			ctx, cancel, client := newLoginClient(t, t.Context(), input.Client, originalTransport.(*http.Transport))
			defer cancel()
			client.Jar = nil
			body := &mfaRegenerateTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
			var native *http.Response
			client.Transport = mfaRegenerateTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				_ = r.Body.Close()
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].Value != cookie.Value {
					t.Error("regeneration selected foreign current/companion cookies")
				}
				native = &http.Response{StatusCode: status, Header: http.Header{
					"Location": {input.Origin + "/other"}, "Cache-Control": {"no-store"}, "Retry-After": {"7"},
					"X-Csrf-Token": {"synthetic-native-proof"},
					"Set-Cookie":   {"__Host-identity=synthetic-native-successor; Path=/; HttpOnly; Secure; SameSite=Lax", "__Host-identity_csrf=synthetic-native-csrf; Path=/; Secure; SameSite=Lax"},
				}, Body: body, Request: r}
				return native, nil
			})
			wire, err := mfaRecoveryRegenerateBody(input)
			if err != nil {
				t.Fatal("valid native input rejected")
			}
			response, err := sendMFARecoveryRegenerate(t, ctx, client, origin, input.CSRF, cookie, wire)
			if err != nil || response != native || body.reads != 0 || body.closes != 0 || response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || len(response.Cookies()) != 2 {
				t.Fatal("regeneration read, closed or interpreted native response custody")
			}
			_ = response.Body.Close()
			if calls != 1 || redirects != 0 || foreign.reads != 0 || foreign.writes != 0 || input.Client.Transport != originalTransport || input.Client.Jar != originalJar || input.Client.Timeout != time.Second || client.Timeout != time.Second || client.Jar != nil || !reflect.DeepEqual(foreign.jar.Cookies(origin), before) {
				t.Fatal("regeneration followed a redirect, retried or changed borrowed client/jar")
			}
			current, err := originalRefreshCookie(input.Session, origin)
			if err != nil || !reflect.DeepEqual(current, cookie) || input.CSRF != mfaRegenerateTestCSRF {
				t.Fatal("regeneration adopted response cookie or synchronizer")
			}
		})
	}
}

func TestIdentitytestMFARecoveryRegenerateRejectsMalformedInputsBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*MFARecoveryRegenerateRequest)
	}{
		{"no command", func(r *MFARecoveryRegenerateRequest) { r.CommandID = "" }},
		{"zero command", func(r *MFARecoveryRegenerateRequest) { r.CommandID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical command", func(r *MFARecoveryRegenerateRequest) { r.CommandID = "AQEBAQEBAQEBAQEBAQEBAR" }},
		{"long command", func(r *MFARecoveryRegenerateRequest) { r.CommandID = strings.Repeat("a", 129) }},
		{"whitespace command", func(r *MFARecoveryRegenerateRequest) { r.CommandID += " " }},
		{"no proof", func(r *MFARecoveryRegenerateRequest) { r.ProofID = "" }},
		{"zero proof", func(r *MFARecoveryRegenerateRequest) { r.ProofID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical proof", func(r *MFARecoveryRegenerateRequest) { r.ProofID = "AgICAgICAgICAgICAgICAgJ" }},
		{"long proof", func(r *MFARecoveryRegenerateRequest) { r.ProofID = strings.Repeat("a", 129) }},
		{"whitespace proof", func(r *MFARecoveryRegenerateRequest) { r.ProofID = " " + r.ProofID }},
		{"same command and proof", func(r *MFARecoveryRegenerateRequest) { r.ProofID = r.CommandID }},
		{"no CSRF", func(r *MFARecoveryRegenerateRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *MFARecoveryRegenerateRequest) { r.CSRF = "synthetic-private-CSRF" }},
		{"no client", func(r *MFARecoveryRegenerateRequest) { r.Client = nil }},
		{"no transport", func(r *MFARecoveryRegenerateRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *MFARecoveryRegenerateRequest) { r.Client.Transport = mfaRegenerateTestTransport(nil) }},
		{"unverified TLS", func(r *MFARecoveryRegenerateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *MFARecoveryRegenerateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *MFARecoveryRegenerateRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *MFARecoveryRegenerateRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *MFARecoveryRegenerateRequest) { r.Origin += "/" }},
		{"origin query", func(r *MFARecoveryRegenerateRequest) { r.Origin += "?commandID=private" }},
		{"different fixture origin", func(r *MFARecoveryRegenerateRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"no fixture", func(r *MFARecoveryRegenerateRequest) { r.Session = SessionFixture{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := mfaRegenerateTestRequest(t)
			test.change(&input)
			response, err := IdentitytestMFARecoveryRegenerate(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "private.invalid") {
				t.Fatal("malformed regeneration input reached IO or disclosed custody")
			}
		})
	}
}

func TestIdentitytestMFARecoveryRegenerateRejectsClosedAndExpiredFixture(t *testing.T) {
	for _, closed := range []bool{false, true} {
		input := mfaRegenerateTestRequest(t)
		if closed {
			input.Session.state.close()
		} else {
			input.Session.state.mu.Lock()
			input.Session.state.cookie.MaxAge = 60
			input.Session.state.cookie.Expires = time.Now().Add(-time.Minute)
			input.Session.state.mu.Unlock()
		}
		response, err := IdentitytestMFARecoveryRegenerate(t, t.Context(), input)
		var conflict identity.ConflictError
		if response != nil || !errors.As(err, &conflict) {
			t.Fatal("regeneration reused closed or expired original cookie custody")
		}
	}
}

func TestIdentitytestMFARecoveryRegenerateRequiresOwnerAndContext(t *testing.T) {
	input := mfaRegenerateTestRequest(t)
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestMFARecoveryRegenerate(owner, t.Context(), input)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("regeneration accepted absent test ownership")
		}
	}
	response, err := IdentitytestMFARecoveryRegenerate(t, nil, input)
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("regeneration accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestMFARecoveryRegenerate(t, ctx, input); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("regeneration lost original cancellation")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if response, err := IdentitytestMFARecoveryRegenerate(t, ctx, input); response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("regeneration lost original expired deadline")
	}
}

func TestIdentitytestMFARecoveryRegenerateCleanupAndDeadline(t *testing.T) {
	var response *http.Response
	body := &mfaRegenerateTestBody{Reader: strings.NewReader(`{"native":"unparsed"}`)}
	t.Run("bounded unread response", func(t *testing.T) {
		input := mfaRegenerateTestRequest(t)
		origin, _ := url.Parse(input.Origin)
		cookie, err := originalRefreshCookie(input.Session, origin)
		if err != nil {
			t.Fatal("could not select original fixture cookie")
		}
		parent, stop := context.WithTimeout(context.Background(), time.Second)
		t.Cleanup(stop)
		ctx, _, client := newLoginClient(t, parent, input.Client, input.Client.Transport.(*http.Transport))
		client.Jar = nil
		client.Transport = mfaRegenerateTestTransport(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: body, Request: r}, nil
		})
		wire, err := mfaRecoveryRegenerateBody(input)
		if err != nil {
			t.Fatal("valid native intent rejected")
		}
		response, err = sendMFARecoveryRegenerate(t, ctx, client, origin, input.CSRF, cookie, wire)
		if err != nil || response == nil || response.Request.Context().Err() != nil || body.reads != 0 || body.closes != 0 {
			t.Fatal("regeneration consumed or ended response before handoff")
		}
		want, _ := parent.Deadline()
		got, bounded := response.Request.Context().Deadline()
		if !bounded || !got.Equal(want) {
			t.Fatal("regeneration extended original response deadline")
		}
	})
	if response == nil || response.Request.Context().Err() == nil || body.reads != 0 || body.closes != 1 {
		t.Fatal("regeneration cleanup did not close unread response and cancel IO")
	}
}

func TestIdentitytestMFARecoveryRegenerateSanitizesUncertainIOWithoutRetry(t *testing.T) {
	input := mfaRegenerateTestRequest(t)
	origin, _ := url.Parse(input.Origin)
	cookie, err := originalRefreshCookie(input.Session, origin)
	if err != nil {
		t.Fatal("could not select original fixture cookie")
	}
	var calls int
	client := &http.Client{Transport: mfaRegenerateTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		_ = r.Body.Close()
		return nil, errors.New("synthetic-private-transport-detail")
	})}
	wire, err := mfaRecoveryRegenerateBody(input)
	if err != nil {
		t.Fatal("valid native intent rejected")
	}
	response, err := sendMFARecoveryRegenerate(t, t.Context(), client, origin, input.CSRF, cookie, wire)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), input.CommandID) || strings.Contains(err.Error(), input.ProofID) || calls != 1 {
		t.Fatal("uncertain regeneration IO was accepted, replayed or disclosed")
	}
}

func TestIdentitytestMFARecoveryRegenerateRequestRedactsCustody(t *testing.T) {
	input := mfaRegenerateTestRequest(t)
	input.Origin, input.CSRF, input.CommandID, input.ProofID = "synthetic-private-origin", "synthetic-private-CSRF", "synthetic-private-command", "synthetic-private-proof"
	for _, value := range []any{input, &input} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") {
				t.Fatal("regeneration formatting disclosed borrowed custody")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("regeneration JSON export disclosed borrowed custody")
		}
	}
	if data, err := input.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("regeneration text export disclosed borrowed custody")
	}
}

const mfaRegenerateTestCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func mfaRegenerateTestRequest(t testing.TB) MFARecoveryRegenerateRequest {
	t.Helper()
	origin, _ := url.Parse("https://127.0.0.1:8443")
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("could not create ordinary fixture policy")
	}
	cookie, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("could not obtain ordinary fixture attributes")
	}
	cookie.Value, cookie.MaxAge, cookie.Expires = "synthetic-mfa-original-cookie", 0, time.Time{}
	// This inert original-response adoption tests transport custody, not signin.
	fixture, err := NewSessionFixture(t, &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {cookie.String()}}, Request: &http.Request{URL: origin}, TLS: &tls.ConnectionState{HandshakeComplete: true}}, policy)
	if err != nil {
		t.Fatal("could not adopt synthetic ordinary fixture")
	}
	jar, _ := cookiejar.New(nil)
	jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-foreign-current", Path: "/", Secure: true, HttpOnly: true}, {Name: "__Host-identity_device", Value: "synthetic-foreign-companion", Path: "/", Secure: true}})
	return MFARecoveryRegenerateRequest{
		Client: &http.Client{Jar: &mfaRegenerateTestJar{jar: jar}, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}},
		Origin: origin.String(), Session: fixture, CSRF: mfaRegenerateTestCSRF,
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ProofID: "AgICAgICAgICAgICAgICAg",
	}
}

type mfaRegenerateTestTransport func(*http.Request) (*http.Response, error)

func (f mfaRegenerateTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type mfaRegenerateTestBody struct {
	io.Reader
	reads, closes int
}

func (b *mfaRegenerateTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *mfaRegenerateTestBody) Close() error               { b.closes++; return nil }

type mfaRegenerateTestJar struct {
	jar           http.CookieJar
	reads, writes int
}

func (j *mfaRegenerateTestJar) Cookies(u *url.URL) []*http.Cookie {
	j.reads++
	return j.jar.Cookies(u)
}

func (j *mfaRegenerateTestJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.writes++
	j.jar.SetCookies(u, cookies)
}
