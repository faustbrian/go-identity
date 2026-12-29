package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferencePhoneVerificationLoopback borrows the native parent's original
// successful send and already captured disposable wrong-code selection. It
// verifies the typed original-key acknowledgement and one uniform denial, not
// positive completion. The parent establishes the original authenticated session
// before Send; the child observes its expected ordinary-read denial afterward.
// The parent owns delivery-count, attempt and durable positive-effect assertions;
// this child never computes or returns a code.
func TestReferencePhoneVerificationLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PHONE_VERIFICATION_STDIN") != "1" {
		t.Skip("no isolated Reference phone verification fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OriginalSessionCookie, OriginalDeviceCookie    string
		SessionCookieSameSite                                               string
		CSRF, RequestKey, FlowID, Number, ProofID, SendCommandID, WrongCode string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(fixture.OriginalSessionCookie) > 9216 || len(fixture.OriginalDeviceCookie) > 9216 || fixture.FlowID == "" {
		t.Fatal("invalid isolated Reference phone verification fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference phone loopback trust")
	}
	// The parent passes the graph's configured session scope; a missing or
	// unknown scope is refused, never defaulted.
	sameSite, selected := map[string]http.SameSite{"Strict": http.SameSiteStrictMode, "Lax": http.SameSiteLaxMode}[fixture.SessionCookieSameSite]
	if !selected {
		t.Fatal("invalid original Reference phone session scope selection")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: sameSite})
	if err != nil {
		t.Fatal("invalid original Reference phone session policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original Reference phone session scope")
	}
	original, err := http.ParseSetCookie(fixture.OriginalSessionCookie)
	if err != nil || !referenceRefreshCookieScope(original, attributes) {
		t.Fatal("invalid original Reference phone session custody")
	}
	device, err := http.ParseSetCookie(fixture.OriginalDeviceCookie)
	if err != nil || device.Name != "__Host-identity_device" {
		t.Fatal("invalid original Reference phone device custody")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original Reference phone synchronizer")
	}
	if _, err := identity.ParseCommandID(fixture.SendCommandID); err != nil || len(fixture.WrongCode) != 6 {
		t.Fatal("invalid original Reference phone challenge or wrong-code selection")
	}
	for i := range len(fixture.WrongCode) {
		if fixture.WrongCode[i] < '0' || fixture.WrongCode[i] > '9' {
			t.Fatal("invalid original Reference phone wrong-code selection")
		}
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct real Reference phone session observation")
	}
	request.AddCookie(original)
	current, err := client.Do(request)
	if err != nil || current == nil {
		t.Fatal("real Reference phone session observation did not return a response")
	}
	var observed struct {
		Authenticated bool            `json:"authenticated"`
		NeedsRefresh  bool            `json:"needsRefresh"`
		Principal     json.RawMessage `json:"principal"`
		Session       json.RawMessage `json:"session"`
	}
	if readReferenceConsumerJSON(current, &observed) != nil || !referenceAdminInventoryHTTPS(current, origin.String()+"/v1/session/get", http.MethodGet) ||
		current.StatusCode != http.StatusOK || observed.Authenticated || observed.NeedsRefresh || len(observed.Session) != 0 || len(observed.Principal) != 0 ||
		len(current.Header.Values("Set-Cookie")) != 0 || len(current.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("real Reference pending phone attachment did not invalidate ordinary original-session authority safely")
	}
	// Send's pending identifier attach advances its epoch (ApplyIdentifierChange),
	// so ordinary GET must deny. The parent's pre-send positive GET and original
	// Set-Cookie establish provenance; this read verifies TLS, not renewed authority.
	// password/postgres.PhoneVerificationSession independently authenticates retained
	// original possession for native Send/Verify after that epoch change.
	adoption := *current
	adoption.Header = current.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.OriginalSessionCookie)
	signinURL := *origin
	signinURL.Path = "/v1/password/signin"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original Reference phone session metadata")
	}

	type phoneReceipt struct {
		Accepted          bool               `json:"accepted"`
		Verified          bool               `json:"verified"`
		CommandID         identity.CommandID `json:"commandID"`
		CommitOutcome     string             `json:"commitOutcome"`
		IdentifierID      string             `json:"identifierID"`
		IdentifierVersion uint64             `json:"identifierVersion"`
		Recovery          json.RawMessage    `json:"recovery"`
		Error             string             `json:"error"`
	}
	read := func(response *http.Response, requestErr error, path string, send bool) phoneReceipt {
		t.Helper()
		if requestErr != nil || response == nil || response.Body == nil {
			t.Fatal("typed Reference phone caller did not return a native response")
		}
		defer response.Body.Close()
		mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if !referenceAdminInventoryHTTPS(response, origin.String()+path, http.MethodPost) || mediaErr != nil || mediaType != "application/json" ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("typed Reference phone caller lost verified native response or credential-free headers")
		}
		request := response.Request
		cookies := request.Cookies()
		wantCookies := 1
		if send {
			wantCookies = 2
		}
		if len(cookies) != wantCookies || cookies[0].Name != original.Name || cookies[0].Value != original.Value ||
			request.Header.Get("Origin") != fixture.Origin || len(request.Header.Values("Origin")) != 1 ||
			request.Header.Get("X-CSRF-Token") != fixture.CSRF || len(request.Header.Values("X-CSRF-Token")) != 1 ||
			request.Header.Get("Content-Type") != "application/json" || request.GetBody != nil || request.ContentLength <= 0 || request.ContentLength > 16384 ||
			len(request.Header.Values("Authorization")) != 0 || len(request.Header.Values("X-API-Key")) != 0 {
			t.Fatal("typed Reference phone caller changed original custody or exact native request")
		}
		if send {
			if cookies[1].Name != device.Name || cookies[1].Value != device.Value || request.Header.Get("Idempotency-Key") != fixture.RequestKey || len(request.Header.Values("Idempotency-Key")) != 1 {
				t.Fatal("typed Reference phone send changed original device or original explicit key")
			}
		} else if len(request.Header.Values("Idempotency-Key")) != 0 {
			t.Fatal("typed Reference phone verification introduced a forbidden retry key")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		defer clear(body)
		closed := response.Body.Close()
		if err != nil || closed != nil || len(body) > 16384 {
			t.Fatal("typed Reference phone response violated bounds or body ownership")
		}
		// Inspect decoded strings so JSON escaping cannot hide a credential,
		// destination, action proof, original send key or wrong-code echo.
		tokens := json.NewDecoder(bytes.NewReader(body))
		for {
			token, err := tokens.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal("typed Reference phone response is not native JSON")
			}
			if text, ok := token.(string); ok {
				for _, secret := range []string{original.Value, device.Value, fixture.CSRF, fixture.Number, fixture.ProofID, fixture.RequestKey, fixture.WrongCode} {
					if secret != "" && strings.Contains(text, secret) {
						t.Fatal("typed Reference phone response disclosed original private custody")
					}
				}
			}
		}
		var receipt phoneReceipt
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("typed Reference phone caller received an unexpected native projection")
		}
		defer clear(receipt.Recovery)
		return receipt
	}

	sent, err := identitytest.IdentitytestPhoneVerificationSend(t, ctx, identitytest.PhoneVerificationSendRequest{
		Client: client, Origin: fixture.Origin, Session: adopted, Device: device, CSRF: fixture.CSRF,
		RequestKey: fixture.RequestKey, FlowID: fixture.FlowID, Number: fixture.Number, ProofID: fixture.ProofID,
	})
	acknowledged := read(sent, err, "/v1/phone/send-verification", true)
	if sent.StatusCode != http.StatusAccepted || !acknowledged.Accepted || acknowledged.Verified || acknowledged.CommandID != identity.CommandID(fixture.SendCommandID) ||
		acknowledged.CommitOutcome != "committed" || acknowledged.Error != "" || acknowledged.IdentifierID != "" || acknowledged.IdentifierVersion != 0 || len(acknowledged.Recovery) != 0 {
		t.Fatal("typed Reference phone send did not retain the same original committed acknowledgement")
	}
	denied, err := identitytest.IdentitytestPhoneVerification(t, ctx, identitytest.PhoneVerificationRequest{
		Client: client, Origin: fixture.Origin, Session: adopted, CSRF: fixture.CSRF,
		FlowID: fixture.FlowID, SendCommandID: identity.CommandID(fixture.SendCommandID), Code: fixture.WrongCode,
	})
	rejected := read(denied, err, "/v1/phone/verify", false)
	if denied.StatusCode != http.StatusForbidden || rejected.Accepted || rejected.Verified || rejected.Error != "denied" || rejected.IdentifierID != "" || rejected.IdentifierVersion != 0 {
		t.Fatal("typed Reference phone verification did not preserve the native uniform wrong-code denial")
	}
	t.Log("identitytest phone verification caller verified")
}
