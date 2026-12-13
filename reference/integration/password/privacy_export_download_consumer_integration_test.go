//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

type nativePrivacyDownloadConsumer struct {
	binary string
	server *httptest.Server
}

func newNativePrivacyDownloadConsumer(t *testing.T) *nativePrivacyDownloadConsumer {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_PRIVACY_DOWNLOAD_BINARY")
	if binary == "" {
		return nil
	}
	file, err := os.Stat(binary)
	if !filepath.IsAbs(binary) || err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0111 == 0 {
		t.Fatal("explicit external privacy download test binary required")
	}
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	return &nativePrivacyDownloadConsumer{binary: binary, server: server}
}

func (c *nativePrivacyDownloadConsumer) origin() string {
	if c == nil {
		return nativePrivacyDownloadOrigin
	}
	return "https://" + c.server.Listener.Addr().String()
}

func proveNativePrivacyDownloadConsumer(t *testing.T, ctx context.Context, pool *database.Pool, policy identityhttp.TransportPolicy, config reference.PrivacyDownloadHTTPConfig, issue sessionpg.PrivacyDownloadIssueRequest, cookieWire, csrfWire string, archiveLength int, archiveDigest [32]byte, consumer *nativePrivacyDownloadConsumer) {
	t.Helper()
	feature, err := reference.NewPrivacyDownloadHTTPFeature(config)
	if err != nil {
		t.Fatal("compose native HTTPS privacy download and status", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(operations) != 3 {
		t.Fatal("select native status, capability issue and download", err)
	}
	router, _, err := identityhttp.NewRouter(policy, operations, nil)
	if err != nil {
		t.Fatal("construct native privacy download router", err)
	}
	server := consumer.server
	server.Config.Handler = router
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	if server.URL != issue.Origin || server.Certificate() == nil {
		t.Fatal("native issuance must select the actual loopback HTTPS origin")
	}

	policyCookie, err := config.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal("recover original native session cookie attributes", err)
	}
	policyCookie.Value, policyCookie.Expires, policyCookie.MaxAge = cookieWire, time.Time{}, 0
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	fixture, err := json.Marshal(struct {
		Origin, Certificate, OriginalCookie, CSRF, Audience, ExpectedDigest string
		JobID                                                               identity.PrivacyExportJobID
		ExpectedVersion                                                     uint64
		ExpectedLength                                                      int
	}{
		Origin: server.URL, Certificate: string(certificate), OriginalCookie: policyCookie.String(), CSRF: csrfWire,
		Audience: config.Audience, ExpectedDigest: hex.EncodeToString(archiveDigest[:]), JobID: issue.ExportID,
		ExpectedVersion: issue.PublicationGeneration, ExpectedLength: archiveLength,
	})
	defer clear(fixture)
	if err != nil || len(fixture) > 16384 {
		t.Fatal("invalid isolated native privacy download fixture envelope")
	}
	const marker = "identitytest native privacy download verified"
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, consumer.binary, "-test.run=^TestReferencePrivacyExportDownloadLoopback$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_PRIVACY_DOWNLOAD_STDIN=1")
	command.Stdin = bytes.NewReader(fixture)
	output, err := command.Output()
	defer clear(output)
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatal("external privacy download consumer did not verify native HTTPS")
	}
	assertNativePrivacyDownloadSpend(t, ctx, pool, issue.Source.TenantID)
	t.Log(marker)
}

func assertNativePrivacyDownloadSpend(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID) {
	t.Helper()
	var grants int
	var originalSpend string
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*), coalesce(min(command_id),'')
FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND state='finalized' AND uses=1`,
		string(tenant), nativePrivacyDownloadPurpose).Scan(&grants, &originalSpend); err != nil || grants != 1 {
		t.Fatal("external consumer did not finalize exactly one original native grant", err)
	}
	receipt, err := base64.RawURLEncoding.Strict().DecodeString(originalSpend)
	if err != nil || len(receipt) != 16 {
		t.Fatal("external consumer did not retain a valid native spend receipt")
	}
	var state string
	var audits int
	if err := pool.Raw().QueryRow(ctx, `SELECT c.state,
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=c.command_id)
FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id=$2`,
		string(tenant), receipt).Scan(&state, &audits); err != nil || state != "committed" || audits != 1 {
		t.Fatal("external consumer did not retain exactly one committed native spend and audit", err)
	}
}
