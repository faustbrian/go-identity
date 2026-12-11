//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

// Reuse the already eligible native cookie, rather than making a separate
// synthetic refresh clock or transferring any successor cookies between tests.
func assertExternalSessionCookieRefresh(t *testing.T, ctx context.Context, certificate *x509.Certificate, origin string,
	cookie *http.Cookie, csrf string, current sessionhttp.GetResponse, version uint64,
) bool {
	t.Helper()
	const selection = "IDENTITYTEST_REFERENCE_SESSION_COOKIE_REFRESH_BINARY"
	binary := os.Getenv(selection)
	if binary == "" {
		return false
	}
	if !filepath.IsAbs(binary) || certificate == nil || cookie == nil || cookie.Raw == "" || current.Session == nil || current.Principal == nil || version == 0 {
		t.Fatal("invalid external refresh fixture")
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	wire, err := json.Marshal(struct {
		Origin, Certificate, OriginalCookie, CSRF, SessionID, TenantID, UserID string
		ExpectedVersion                                                        uint64
		AbsoluteExpiresAt                                                      time.Time
	}{
		Origin: origin, Certificate: string(cert), OriginalCookie: cookie.Raw, CSRF: csrf,
		SessionID: current.Session.ID, TenantID: string(current.Principal.TenantID), UserID: string(current.Principal.UserID),
		ExpectedVersion: version, AbsoluteExpiresAt: current.Session.AbsoluteExpiresAt,
	})
	defer clear(wire)
	if err != nil || len(wire) > 16<<10 {
		t.Fatal("invalid private refresh fixture envelope")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceSessionCookieRefreshLoopback$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_SESSION_COOKIE_REFRESH_STDIN=1")
	command.Stdin = bytes.NewReader(wire)
	output, err := command.Output()
	defer clear(output)
	const marker = "identitytest session cookie refresh verified"
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatal("isolated external cookie-refresh consumer did not complete")
	}
	t.Log("external verified HTTPS consumer passed:", marker)
	return true
}
