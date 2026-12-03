package identitytest_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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
	reset := os.Getenv("IDENTITYTEST_REFERENCE_PASSWORD_RESET")
	change := os.Getenv("IDENTITYTEST_REFERENCE_PASSWORD_CHANGE")
	profile, err := selectReferenceDriverSigninProfile(selection)
	if err != nil {
		t.Fatal("Reference email OTP selection must be unset or exactly 1")
	}
	invalidReplacement := reset != "" && reset != "1" || change != "" && change != "1"
	bothReplacements := reset != "" && change != ""
	wrongSignin := (reset != "" || change != "") && profile != referenceDriverPasswordSignin
	if invalidReplacement || bothReplacements || wrongSignin {
		t.Fatal("select at most one password replacement profile, set to exactly 1, with ordinary password signin")
	}
	if originText == "" && trustPath == "" && mailPath == "" && selection == "" && reset == "" && change == "" {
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
	verified, err := identitytest.IdentitytestVerifiedUser(t, ctx, identitytest.VerifiedUserRequest{
		Client: client, Origin: origin.String(), Recipient: address, Password: password,
		SignupKey: hex.EncodeToString(unique[:]), Capture: mail,
	})
	if err != nil || verified.UserID == "" {
		t.Fatal("public Reference registration did not confirm the disposable user")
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
		original, err = identitytest.IdentitytestEmailOTPLogin(t, ctx, identitytest.EmailOTPLoginRequest{
			Client: client, Origin: origin.String(), Recipient: address,
			SendKey: "identitytest-otp-" + hex.EncodeToString(unique[:]), Capture: mail,
		})
		if err != nil {
			t.Fatal("public Reference email OTP login dialog failed")
		}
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
	switch {
	case reset == "1":
		original = exerciseReferencePasswordReplacement(t, ctx, client, origin, address, password, verified.UserID, baselineTenant, original, policy, func(newPassword, _ string) {
			completeReferencePasswordReset(t, ctx, client, origin, mail, address, newPassword)
		})
	case change == "1":
		original = exerciseReferencePasswordReplacement(t, ctx, client, origin, address, password, verified.UserID, baselineTenant, original, policy, func(newPassword, synchronizer string) {
			completeReferencePasswordChange(t, ctx, client, origin, password, newPassword, synchronizer)
		})
	}
	assertReferenceCookieConsumer(t, ctx, referenceCookieConsumerInput{
		Signin: original, Client: client, CookiePolicy: policy,
		ExpectedTenantID: baselineTenant, ExpectedUserID: verified.UserID, SigninProfile: profile,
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
