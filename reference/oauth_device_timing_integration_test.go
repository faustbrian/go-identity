//go:build integration

package reference_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-oauth-server/device"
)

func TestReferencePostgresOAuthDeviceNativeTimingHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthDevice: true, oauthDeviceTiming: true,
	})
}

func TestReferencePostgresOAuthDeviceToolkitTimingHTTPS(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DEVICE_BINARY") == "" {
		t.Skip("no isolated public device consumer supplied for native expiry timing")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthDevice: true, oauthDeviceTiming: true,
	})
}

type referenceTimingDeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

func proveReferenceDeviceTimingHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, origin string, certificate *x509.Certificate) {
	t.Helper()
	call := func(path string, form url.Values, status int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal("construct native device timing request")
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual native device timing HTTPS request failed")
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.StatusCode != status {
			t.Fatal("native device timing status or bounded body", path, response.StatusCode, "expected", status)
		}
		if response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("native device timing lost HTTPS, cache policy or separate browser custody")
		}
		return wire
	}
	decode := func(wire []byte, target any) {
		t.Helper()
		decoder := json.NewDecoder(strings.NewReader(string(wire)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(target); err != nil {
			t.Fatal("native device timing response did not match its standard wire shape")
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			t.Fatal("native device timing response contained trailing JSON")
		}
	}
	issue := func() (referenceTimingDeviceAuthorization, time.Time) {
		t.Helper()
		form := url.Values{
			"client_id": {referenceDeviceClient}, "scope": {"identity:read"},
			"resource": {"https://resource.example"},
		}
		wire := call("/oauth2/device_authorization", form, http.StatusOK)
		received := time.Now()
		var issued referenceTimingDeviceAuthorization
		decode(wire, &issued)
		code, err := base64.RawURLEncoding.DecodeString(issued.DeviceCode)
		if err != nil || len(code) != 32 || base64.RawURLEncoding.EncodeToString(code) != issued.DeviceCode || len(issued.UserCode) != 9 || issued.UserCode[4] != '-' {
			t.Fatal("native device timing issuance lost canonical code custody")
		}
		if issued.VerificationURI != origin+"/v1/oauth-server/device-inspect" || issued.VerificationURIComplete != origin+"/v1/oauth-server/device-inspect?"+(url.Values{"user_code": {issued.UserCode}}).Encode() || issued.Interval != 5 || issued.ExpiresIn < 1 || issued.ExpiresIn > 60 {
			t.Fatal("native device timing issuance changed configured URI, interval or lifetime")
		}
		return issued, received
	}
	pollError := func(issued referenceTimingDeviceAuthorization, want string) {
		t.Helper()
		form := url.Values{
			"client_id": {referenceDeviceClient}, "grant_type": {device.GrantType},
			"device_code": {issued.DeviceCode},
		}
		wire := call("/oauth2/token", form, http.StatusBadRequest)
		var result struct {
			Error string `json:"error"`
		}
		decode(wire, &result)
		if result.Error != want {
			t.Fatal("native device timing returned the wrong protocol condition", result.Error, "expected", want)
		}
	}

	toolkit := selectReferenceDeviceToolkit(t, base, origin, certificate)
	var externalCode string
	var externalExpiry time.Time
	if toolkit != nil {
		issued := toolkit.run(t, ctx, "issue", "")
		received := time.Now()
		var lifetime int64
		if len(issued) != 6 || json.Unmarshal(issued["device_code"], &externalCode) != nil || len(externalCode) != 43 ||
			json.Unmarshal(issued["expires_in"], &lifetime) != nil || lifetime < 1 || lifetime > 60 {
			t.Fatal("external public expiry requires an original native code and bounded lifetime")
		}
		externalExpiry = received.Add(time.Duration(lifetime+1) * time.Second)
	}
	untouched, received := issue()
	early, earlyReceived := issue()
	if early.DeviceCode == untouched.DeviceCode || early.UserCode == untouched.UserCode {
		t.Fatal("native device timing cases did not receive separate device requests")
	}
	if time.Since(earlyReceived) >= time.Duration(early.Interval)*time.Second {
		t.Fatal("native early-poll proof missed the advertised initial polling window")
	}
	pollError(early, "slow_down")

	// The native policy uses its real minimum 60-second TTL. HTTP floors
	// expires_in to whole seconds, so one additional second after receipt
	// covers that rounding without changing the native clock or timestamps.
	expiry := received.Add(time.Duration(untouched.ExpiresIn+1) * time.Second)
	if externalExpiry.After(expiry) {
		expiry = externalExpiry
	}
	timer := time.NewTimer(time.Until(expiry))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("native device expiry proof exceeded its whole-journey budget")
	case <-timer.C:
	}
	if time.Now().Before(expiry) {
		t.Fatal("native device expiry proof polled before its advertised lifetime elapsed")
	}
	pollError(untouched, "expired_token")
	if toolkit != nil {
		t.Run("external-public-expiry", func(t *testing.T) {
			out := toolkit.run(t, ctx, "expired", externalCode)
			var condition string
			if len(out) != 1 || json.Unmarshal(out["error"], &condition) != nil || condition != "expired_token" {
				t.Fatal("external original public device poll did not return exact token-free expiry")
			}
		})
	}
}
