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
)

func assertExternalOAuthClientPublicRead(t *testing.T, ctx context.Context, certificate *x509.Certificate, origin string, cookie *http.Cookie, clientID string, public bool) {
	t.Helper()
	const selection = "IDENTITYTEST_REFERENCE_OAUTH_CLIENT_PUBLIC_READ_BINARY"
	binary := os.Getenv(selection)
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || certificate == nil || cookie == nil || cookie.Raw == "" || clientID == "" {
		t.Fatal("invalid external OAuth client metadata fixture")
	}

	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	wire, err := json.Marshal(struct {
		Origin, Certificate, SigninSetCookie, CookieName, ClientID string
		SameSite                                                   http.SameSite
		Public                                                     bool
	}{
		Origin: origin, Certificate: string(cert), SigninSetCookie: cookie.Raw,
		CookieName: cookie.Name, ClientID: clientID, SameSite: cookie.SameSite, Public: public,
	})
	defer clear(wire)
	if err != nil || len(wire) > 16<<10 {
		t.Fatal("invalid private OAuth client metadata fixture envelope")
	}

	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^TestOAuthClientPublicReadReferenceLoopback$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_OAUTH_CLIENT_PUBLIC_READ_STDIN=1")
	command.Stdin = bytes.NewReader(wire)
	output, err := command.Output()
	defer clear(output)
	const marker = "identitytest authenticated OAuth public client read verified"
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatal("isolated external OAuth client metadata consumer did not complete")
	}
	t.Log(marker)
}
