//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// Invoke before the established native transfer journey signs out the original
// browser. Exact listener certificates and original signin cookies are borrowed;
// this helper starts no server and never constructs authentication authority.
func proveReferenceSessionTransferConsumer(t *testing.T, ctx context.Context, source, target referenceTransferTLSEndpoint, sourceCertificate, targetCertificate []byte, tenant identity.TenantID, user identity.UserID, policy session.CookiePolicy, sourceCookies []*http.Cookie, csrf string) {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_SESSION_TRANSFER_BINARY")
	if binary == "" {
		return
	}
	file, err := os.Stat(binary)
	if !filepath.IsAbs(binary) || err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0111 == 0 {
		t.Fatal("explicit external session transfer test binary required")
	}
	if len(sourceCertificate) == 0 || len(targetCertificate) == 0 {
		t.Fatal("exact native session transfer listener certificates required")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("original native session transfer cookie policy required")
	}
	var original *http.Cookie
	for _, cookie := range sourceCookies {
		if cookie == nil || cookie.Name != attributes.Name {
			continue
		}
		if original != nil {
			t.Fatal("exactly one original native session transfer cookie required")
		}
		original = cookie
	}
	if original == nil || original.Value == "" || original.Valid() != nil || original.Domain != "" || original.Path != attributes.Path ||
		!original.Secure || original.HttpOnly != attributes.HttpOnly || original.SameSite != attributes.SameSite || original.Partitioned || len(original.Unparsed) != 0 {
		t.Fatal("original native session transfer cookie custody required")
	}
	fixture, err := json.Marshal(struct {
		SourceBase, SourceOrigin, SourceCertificate   string
		TargetBase, TargetOrigin, TargetCertificate   string
		OriginalCookie, CSRF, GenerateKey, ConsumeKey string
		CookieName                                    string
		CookieSameSite                                http.SameSite
		TenantID                                      identity.TenantID
		UserID                                        identity.UserID
	}{
		SourceBase: source.Base, SourceOrigin: source.Origin,
		SourceCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sourceCertificate})),
		TargetBase:        target.Base, TargetOrigin: target.Origin,
		TargetCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: targetCertificate})),
		OriginalCookie:    original.String(), CSRF: csrf,
		GenerateKey: "reference-typed-transfer-generate", ConsumeKey: "reference-typed-transfer-consume",
		CookieName: attributes.Name, CookieSameSite: attributes.SameSite, TenantID: tenant, UserID: user,
	})
	defer clear(fixture)
	if err != nil || len(fixture) > 16384 {
		t.Fatal("invalid isolated native session transfer fixture envelope")
	}
	const marker = "identitytest native session transfer verified"
	bounded, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceSessionTransferLoopback$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_SESSION_TRANSFER_STDIN=1")
	command.Stdin = bytes.NewReader(fixture)
	output, err := command.Output()
	defer clear(output)
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatal("external session transfer consumer did not verify native HTTPS")
	}
	t.Log(marker)
}
