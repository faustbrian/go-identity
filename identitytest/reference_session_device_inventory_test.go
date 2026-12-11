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
	var fixture struct{ Origin, Certificate, Identifier, Password, CookieName string }
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &fixture) != nil || fixture.Identifier == "" || fixture.Password == "" {
		t.Fatal("invalid isolated self-device inventory fixture input")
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
			Client: &browser, Origin: origin.String(), Identifier: fixture.Identifier,
			Password: fixture.Password, CallbackURL: origin.String() + "/reset",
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
