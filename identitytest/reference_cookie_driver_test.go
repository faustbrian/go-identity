package identitytest_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceDriverSigninProfileSelection(t *testing.T) {
	for _, test := range []struct {
		selection string
		path      string
	}{
		{"", "/v1/password/signin"},
		{"1", "/v1/otp/signin"},
	} {
		profile, err := selectReferenceDriverSigninProfile(test.selection)
		if err != nil {
			t.Fatal("explicit supported signin profile was rejected")
		}
		path, err := referenceDriverSigninPath(profile)
		if err != nil || path != test.path {
			t.Fatal("signin selection changed its exact public route")
		}
	}
	for _, selection := range []string{"0", "true", " 1", "1\n", "/v1/otp/signin", "private-selection"} {
		if _, err := selectReferenceDriverSigninProfile(selection); err == nil || strings.Contains(err.Error(), selection) {
			t.Fatal("unsupported signin selection was accepted or disclosed")
		}
	}
}

func TestReferenceDriverPreauthOmitsMethodOnlyForNativeOTP(t *testing.T) {
	for _, method := range []string{"signup", "password", ""} {
		body := referenceDriverPreauthBody(method)
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal("preauth body could not be encoded")
		}
		if method == "" {
			if string(wire) != "{}" {
				t.Fatal("native OTP preauth must omit method rather than supply an empty method")
			}
		} else if len(body) != 1 || body["method"] != method {
			t.Fatal("named password/signup preauth selection changed")
		}
	}
}

type referenceDriverSigninProfile uint8

const (
	referenceDriverPasswordSignin referenceDriverSigninProfile = iota
	referenceDriverEmailOTPSignin
)

func selectReferenceDriverSigninProfile(selection string) (referenceDriverSigninProfile, error) {
	switch selection {
	case "":
		return referenceDriverPasswordSignin, nil
	case "1":
		return referenceDriverEmailOTPSignin, nil
	default:
		return referenceDriverPasswordSignin, errReferenceCookieConsumer
	}
}

func referenceDriverSigninPath(profile referenceDriverSigninProfile) (string, error) {
	switch profile {
	case referenceDriverPasswordSignin:
		return "/v1/password/signin", nil
	case referenceDriverEmailOTPSignin:
		return "/v1/otp/signin", nil
	default:
		return "", errReferenceCookieConsumer
	}
}

// TestReferenceCookieConsumerLoopback is the external process entry point for
// the task-owned Reference runtime described in README.md. It must
// never target a shared application. Only fixture origin, public trust and the
// captured-delivery directory cross the process boundary; no authentication
// state, owner key, password or reconstructed response is accepted as input.
func TestReferenceCookieConsumerLoopback(t *testing.T) {
	originText := os.Getenv("IDENTITYTEST_REFERENCE_ORIGIN")
	trustPath := os.Getenv("IDENTITYTEST_REFERENCE_TRUST_PEM")
	mailPath := os.Getenv("IDENTITYTEST_REFERENCE_MAIL")
	selection := os.Getenv("IDENTITYTEST_REFERENCE_EMAIL_OTP")
	profile, err := selectReferenceDriverSigninProfile(selection)
	if err != nil {
		t.Fatal("Reference email OTP selection must be unset or exactly 1")
	}
	if originText == "" && trustPath == "" && mailPath == "" && selection == "" {
		t.Skip("no task-owned Reference loopback fixture configured")
	}
	if originText == "" || trustPath == "" || mailPath == "" {
		t.Fatal("all three Reference loopback fixture inputs are required")
	}
	origin, err := canonicalReferenceDriverOrigin(originText)
	if err != nil {
		t.Fatal("Reference fixture origin must be canonical HTTPS 127.0.0.1 with an explicit port")
	}
	trustPEM, err := readReferenceDriverTrust(trustPath)
	if err != nil {
		t.Fatal("Reference fixture trust certificate could not be read safely")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(trustPEM) {
		t.Fatal("Reference fixture trust certificate is invalid")
	}
	mail, err := identitytest.NewVerificationMailCapture(t, mailPath)
	if err != nil {
		t.Fatal("Reference fixture mailbox could not be opened")
	}

	// This matches the bounded ordinary client in the existing baseline
	// exercise. Proxy is deliberately nil: fixture traffic cannot use an
	// environment proxy or leave its canonical loopback origin via redirects.
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		IdleConnTimeout:       10 * time.Second,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	setupJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("isolated setup jar could not be created")
	}
	client := &http.Client{Transport: transport, Jar: setupJar, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Existing Reference runtime tests use a 40-second complete local profile.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	t.Cleanup(cancel)

	var unique, candidate [32]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal("disposable registration identity could not be generated")
	}
	if _, err := rand.Read(candidate[:]); err != nil {
		t.Fatal("disposable registration password could not be generated")
	}
	address := "identitytest-" + hex.EncodeToString(unique[:16]) + "@example.invalid"
	password := hex.EncodeToString(candidate[:])
	callback := origin.String() + "/confirm"
	flow := issueReferenceDriverPreauth(t, ctx, client, origin, "signup")
	response := postReferenceDriver(t, ctx, client, origin, "/v1/password/signup", map[string]any{
		"flowID": string(flow), "email": address, "password": password, "callbackURL": callback,
	}, hex.EncodeToString(unique[:]))
	var signup struct {
		VerificationRequired bool   `json:"verificationRequired"`
		CommitOutcome        string `json:"commitOutcome"`
		Replayed             bool   `json:"replayed"`
		Error                string `json:"error"`
	}
	if readReferenceConsumerJSON(response, &signup) != nil || response.StatusCode != http.StatusOK || !signup.VerificationRequired || signup.CommitOutcome != "committed" || signup.Replayed || signup.Error != "" || len(response.Cookies()) != 0 {
		t.Fatal("public Reference registration did not commit verification-required signup")
	}

	verification, err := mail.Wait(ctx, identitytest.VerificationMailRequest{Recipient: address, CallbackURL: origin.String() + "/email/confirm"})
	if err != nil {
		t.Fatal("public Reference verification delivery was not captured within the fixture budget")
	}
	token, err := verification.Token()
	if err != nil {
		t.Fatal("public Reference verification delivery is no longer current")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("verification command could not be generated")
	}
	response = postReferenceDriver(t, ctx, client, origin, "/v1/email/verification-confirm", map[string]string{
		"token": token, "callback": callback, "commandID": string(command),
	}, "")
	var confirmed struct {
		Confirmed     bool               `json:"confirmed"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		Replayed      bool               `json:"replayed"`
		Error         string             `json:"error"`
		Address       *struct {
			UserID identity.UserID `json:"userID"`
		} `json:"address"`
	}
	if readReferenceConsumerJSON(response, &confirmed) != nil || response.StatusCode != http.StatusOK || !confirmed.Confirmed || confirmed.CommandID != command || confirmed.CommitOutcome != "committed" || confirmed.Replayed || confirmed.Error != "" || confirmed.Address == nil || confirmed.Address.UserID == "" || len(response.Cookies()) != 0 {
		t.Fatal("public Reference confirmation did not disclose the fresh verified user")
	}

	// Keep this actual response intact, including its body, Request and TLS
	// state. Only the acceptance assertion reads it and adopts its Set-Cookie.
	var original *http.Response
	switch profile {
	case referenceDriverPasswordSignin:
		original, err = identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
			Client: client, Origin: origin.String(), Identifier: address, Password: password, CallbackURL: callback,
		})
		if err != nil {
			t.Fatal("public Reference password login dialog failed")
		}
	case referenceDriverEmailOTPSignin:
		// The native OTP preauth profile is selected by an omitted method.
		// Keep the same original browser jar for Send and consuming signin.
		flow = issueReferenceDriverPreauth(t, ctx, client, origin, "")
		response = postReferenceDriver(t, ctx, client, origin, "/v1/otp/send", map[string]any{
			"flowID": string(flow), "email": address,
		}, "identitytest-otp-"+hex.EncodeToString(unique[:]))
		var sent struct {
			Accepted      bool               `json:"accepted"`
			CommandID     identity.CommandID `json:"commandID"`
			CommitOutcome string             `json:"commitOutcome"`
			Error         string             `json:"error"`
		}
		if readReferenceConsumerJSON(response, &sent) != nil || response.StatusCode != http.StatusAccepted || !sent.Accepted || sent.CommandID == "" || sent.CommitOutcome != "committed" || sent.Error != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("public Reference OTP Send did not commit its original command")
		}
		captured, err := mail.WaitOTP(ctx, identitytest.OTPMailRequest{Recipient: address, VerificationCallbackURL: origin.String() + "/email/confirm"})
		if err != nil {
			t.Fatal("public Reference sign-in code delivery was not captured within the fixture budget")
		}
		code, err := captured.Code()
		if err != nil {
			t.Fatal("public Reference sign-in code delivery is no longer current")
		}
		original = postReferenceDriver(t, ctx, client, origin, "/v1/otp/signin", map[string]any{
			"flowID": string(flow), "sendCommandID": string(sent.CommandID), "code": code,
		}, "")
	default:
		t.Fatal("unsupported Reference signin profile")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("selected native baseline cookie policy is invalid")
	}
	// This is the trusted fixture tenant in cmd/identity-baseline/policy.go,
	// not a tenant selected from a response or supplied by a runtime caller.
	const baselineTenant identity.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
	assertReferenceCookieConsumer(t, ctx, referenceCookieConsumerInput{
		Signin: original, Client: client, CookiePolicy: policy,
		ExpectedTenantID: baselineTenant, ExpectedUserID: confirmed.Address.UserID, SigninProfile: profile,
	})
}

func canonicalReferenceDriverOrigin(text string) (*url.URL, error) {
	if len(text) > 256 {
		return nil, errReferenceCookieConsumer
	}
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() != "127.0.0.1" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errReferenceCookieConsumer
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() || u.Host != "127.0.0.1:"+strconv.Itoa(port) || text != u.String() {
		return nil, errReferenceCookieConsumer
	}
	return u, nil
}

func postReferenceDriver(t testing.TB, ctx context.Context, client *http.Client, origin *url.URL, path string, body any, idempotency string) *http.Response {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal("public Reference request could not be encoded")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal("public Reference request could not be constructed")
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	if idempotency != "" {
		request.Header.Set("Idempotency-Key", idempotency)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("public Reference HTTPS request failed")
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func issueReferenceDriverPreauth(t testing.TB, ctx context.Context, client *http.Client, origin *url.URL, method string) identity.PreAuthTransactionID {
	t.Helper()
	response := postReferenceDriver(t, ctx, client, origin, "/v1/session/preauth-issue", referenceDriverPreauthBody(method), "")
	var flow struct {
		Issued bool                          `json:"issued"`
		FlowID identity.PreAuthTransactionID `json:"flowID"`
	}
	if readReferenceConsumerJSON(response, &flow) != nil || response.StatusCode != http.StatusOK || !flow.Issued || flow.FlowID == "" {
		t.Fatal("public Reference preauth did not issue its native browser flow")
	}
	return flow.FlowID
}

func referenceDriverPreauthBody(method string) map[string]string {
	body := make(map[string]string)
	if method != "" {
		body["method"] = method
	}
	return body
}

func readReferenceDriverTrust(path string) ([]byte, error) {
	// The native baseline bounds the entire generated credentials document at
	// 32768 bytes; its certificate-only fixture export fits the same envelope.
	const maximum = int64(32768)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > maximum {
		return nil, errReferenceCookieConsumer
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errReferenceCookieConsumer
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errReferenceCookieConsumer
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	closed := file.Close()
	if err != nil || closed != nil || int64(len(data)) > maximum {
		return nil, errReferenceCookieConsumer
	}
	return data, nil
}
