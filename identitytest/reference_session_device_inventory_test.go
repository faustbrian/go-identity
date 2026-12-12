package identitytest_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSessionDeviceInventoryLoopback receives disposable signin inputs
// only through the isolated Reference fixture's private pipe. Credentials and
// responses are never written to files or included in test diagnostics.
func TestReferenceSessionDeviceInventoryLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SESSION_DEVICES_STDIN") != "1" {
		t.Skip("no isolated Reference self-device inventory fixture supplied")
	}
	fixture := readReferencePasswordLoopbackFixture(t)
	origin, client, policy := fixture.origin, fixture.client, fixture.policy
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	login := func() (identitytest.SessionFixture, string) {
		t.Helper()
		// Independent ordinary browsers prevent the second preauth/signin
		// dialog from borrowing the first dialog's session or flow cookies.
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal("cannot create isolated Reference signin browser")
		}
		browser := *client
		browser.Jar = jar
		response, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
			Client: &browser, Origin: origin.String(), Identifier: fixture.identifier,
			Password: fixture.password, CallbackURL: origin.String() + "/reset",
		})
		if err != nil || response == nil {
			t.Fatal("real Reference password signin did not return a response")
		}
		defer response.Body.Close()
		var signed referenceSigninProjection
		if readReferenceConsumerJSON(response, &signed) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			!referenceConsumerSigninRequestMatches(response.Request, referenceDriverPasswordSignin) || response.Request.URL.Host != origin.Host ||
			!signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" || signed.CommandID == "" || signed.ChallengeRequired || signed.Error != "" {
			t.Fatal("real Reference password signin did not commit an ordinary session")
		}
		adopted, err := identitytest.NewSessionFixture(t, response, policy)
		if err != nil {
			t.Fatal("cannot adopt original Reference password session")
		}
		return adopted, signed.SessionID
	}
	original, originalID := login()
	_, additionalID := login()
	if originalID == additionalID {
		t.Fatal("independent Reference signin dialogs returned the same session")
	}
	request := identitytest.SessionDeviceInventoryRequest{
		Client: client, Origin: origin.String(), Session: &original, Limit: 1,
	}
	traverse := func(filter *bool) identitytest.SessionDeviceInventoryPage {
		t.Helper()
		request.IncludeInactive, request.Cursor = filter, ""
		seenDevices, seenCursors := map[string]bool{}, map[string]bool{}
		currentCount := 0
		var first identitytest.SessionDeviceInventoryPage
		// The isolated native fixture owns a finite cohort. Bound this proof
		// rather than turning an unexpected continuation into unbounded IO.
		for pageIndex := 0; pageIndex < 16; pageIndex++ {
			page, err := identitytest.IdentitytestSessionDeviceInventory(t, ctx, request)
			if err != nil || page.Sessions == nil || len(page.Sessions) > 1 {
				t.Fatal("real Reference self-device page did not preserve the requested bound")
			}
			if pageIndex == 0 {
				first = page
				if len(first.Sessions) != 1 || first.NextCursor == "" {
					t.Fatal("native session cohort did not expose a nonempty continued page")
				}
			}
			for _, device := range page.Sessions {
				if device.SessionID == "" || seenDevices[device.SessionID] || device.LastSeenAt.IsZero() || !device.ExpiresAt.After(device.LastSeenAt) ||
					device.Current != (device.SessionID == originalID) || (filter == nil || !*filter) && device.Inactive {
					t.Fatal("native inventory changed device identity, current classification or active metadata")
				}
				seenDevices[device.SessionID] = true
				if device.Current {
					currentCount++
				}
				if (device.SessionID == originalID || device.SessionID == additionalID) && device.Inactive {
					t.Fatal("freshly committed ordinary session was classified inactive")
				}
			}
			if page.NextCursor == "" {
				if !seenDevices[originalID] || !seenDevices[additionalID] || currentCount != 1 {
					t.Fatal("native traversal did not return both observed sessions and exactly one current mark")
				}
				return first
			}
			if seenCursors[page.NextCursor] || page.NextCursor == request.Cursor {
				t.Fatal("native self-device continuation did not advance")
			}
			seenCursors[page.NextCursor] = true
			request.Cursor = page.NextCursor
		}
		t.Fatal("native self-device traversal did not complete within the isolated cohort bound")
		return identitytest.SessionDeviceInventoryPage{}
	}
	implicit := traverse(nil)
	includeInactive := false
	if explicit := traverse(&includeInactive); !reflect.DeepEqual(implicit, explicit) {
		t.Fatal("omitted and explicit false inactive filters changed the native first page")
	}
	includeInactive = true
	traverse(&includeInactive)
	request.Session, request.Cursor, request.IncludeInactive = nil, "", nil
	page, err := identitytest.IdentitytestSessionDeviceInventory(t, ctx, request)
	var denied identitytest.SessionDeviceInventoryHTTPError
	if !errors.As(err, &denied) || denied.StatusCode != http.StatusUnauthorized || page.Sessions != nil || page.NextCursor != "" {
		t.Fatal("real Reference inventory did not deny an anonymous read without metadata")
	}
	t.Log("identitytest self-device inventory verified")
}

// TestReferencePasswordRememberLoopback exercises the published password helper
// against the same isolated native Reference graph, never a cookie substitute.
func TestReferencePasswordRememberLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PASSWORD_REMEMBER_STDIN") != "1" {
		t.Skip("no isolated Reference password remember fixture supplied")
	}
	fixture := readReferencePasswordLoopbackFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ordinary, persistent := false, true
	for _, test := range []struct {
		name     string
		remember *bool
	}{{"omitted", nil}, {"browser", &ordinary}, {"persistent", &persistent}} {
		if !t.Run(test.name, func(t *testing.T) {
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal("cannot create isolated Reference signin browser")
			}
			browser := *fixture.client
			browser.Jar = jar
			response, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
				Client: &browser, Origin: fixture.origin.String(), Identifier: fixture.identifier,
				Password: fixture.password, CallbackURL: fixture.origin.String() + "/reset", Remember: test.remember,
			})
			if err != nil || response == nil {
				t.Fatal("real Reference remember signin did not return a response")
			}
			defer response.Body.Close()
			var signed referenceSigninProjection
			if readReferenceConsumerJSON(response, &signed) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
				!referenceConsumerSigninRequestMatches(response.Request, referenceDriverPasswordSignin) || response.Request.URL.Host != fixture.origin.Host ||
				!signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" || signed.CommandID == "" || signed.ChallengeRequired || signed.Error != "" {
				t.Fatal("real Reference remember signin did not commit the requested password session")
			}
			var cookie *http.Cookie
			for _, issued := range response.Cookies() {
				if issued.Name == fixture.cookieName {
					if cookie != nil {
						t.Fatal("real Reference signin returned duplicate session cookies")
					}
					cookie = issued
				}
			}
			if cookie == nil || cookie.Value == "" || cookie.Path != "/" || cookie.Domain != "" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Partitioned {
				t.Fatal("real Reference signin changed the original native session cookie policy")
			}
			if test.remember != nil && *test.remember {
				if cookie.MaxAge <= 0 || !cookie.Expires.After(time.Now()) {
					t.Fatal("explicit remember did not issue a persistent native session cookie")
				}
			} else if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
				t.Fatal("ordinary password signin unexpectedly persisted its session cookie")
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.origin.String()+"/v1/session/get", nil)
			if err != nil {
				t.Fatal("cannot construct native current-session request")
			}
			currentResponse, err := browser.Do(request)
			if err != nil || currentResponse == nil {
				t.Fatal("real Reference remember session read failed")
			}
			var current referenceSessionProjection
			if readReferenceConsumerJSON(currentResponse, &current) != nil || currentResponse.StatusCode != http.StatusOK || currentResponse.TLS == nil || len(currentResponse.TLS.VerifiedChains) == 0 ||
				currentResponse.Request == nil || currentResponse.Request.URL == nil || currentResponse.Request.Method != http.MethodGet || currentResponse.Request.URL.String() != request.URL.String() ||
				!current.Authenticated || current.Principal == nil || current.Principal.TenantID == "" || current.Principal.UserID == "" || current.Session == nil || current.Session.ID != signed.SessionID {
				t.Fatal("real Reference did not authenticate the original remembered session cookie")
			}
		}) {
			return
		}
	}
	t.Log("identitytest password remember verified")
}

type referencePasswordLoopbackFixture struct {
	origin     *url.URL
	client     *http.Client
	policy     session.CookiePolicy
	identifier string
	password   string
	cookieName string
}

type referencePasswordLoopbackInput struct {
	Origin, Certificate, Identifier, Password, CookieName string
}

func readReferencePasswordLoopbackFixture(t *testing.T) referencePasswordLoopbackFixture {
	t.Helper()
	var input referencePasswordLoopbackInput
	readReferencePasswordLoopbackInput(t, &input)
	return newReferencePasswordLoopbackFixture(t, input)
}

func readReferencePasswordLoopbackInput(t *testing.T, dest any) {
	t.Helper()
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, dest) != nil {
		t.Fatal("invalid isolated Reference password fixture input")
	}
}

func newReferencePasswordLoopbackFixture(t *testing.T, fixture referencePasswordLoopbackInput) referencePasswordLoopbackFixture {
	t.Helper()
	if fixture.Identifier == "" || fixture.Password == "" {
		t.Fatal("invalid isolated Reference password fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference loopback trust")
	}
	// The native Reference signin fixture selects Strict for its original
	// ordinary session (reference/configureReferenceSignin), not device hints.
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid original Reference session cookie policy")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return referencePasswordLoopbackFixture{origin: origin, client: client, policy: policy,
		identifier: fixture.Identifier, password: fixture.Password, cookieName: fixture.CookieName}
}
