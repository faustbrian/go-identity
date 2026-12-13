package identitytest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

// TestReferencePrivacyExportDownloadLoopback consumes the native parent's
// original session and already-ready sealed archive. The private pipe carries
// only original custody and independently captured archive metadata. Native
// spending, audit and one-use assertions remain with the parent's real owners.
func TestReferencePrivacyExportDownloadLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PRIVACY_DOWNLOAD_STDIN") != "1" {
		t.Skip("no isolated Reference privacy download fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OriginalCookie, CSRF string
		JobID                                     identity.PrivacyExportJobID
		ExpectedVersion                           uint64
		Audience, ExpectedDigest                  string
		ExpectedLength                            int
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid isolated Reference privacy download fixture")
	}
	if _, err := identity.ParsePrivacyExportJobID(string(fixture.JobID)); err != nil {
		t.Fatal("invalid original Reference privacy export identity")
	}
	if len(fixture.OriginalCookie) > 9216 || fixture.ExpectedVersion == 0 ||
		len(fixture.Audience) == 0 || len(fixture.Audience) > 512 || fixture.ExpectedLength <= 0 || fixture.ExpectedLength > 1<<20 {
		t.Fatal("invalid original Reference privacy download selection")
	}
	expectedDigest, err := hex.DecodeString(fixture.ExpectedDigest)
	if err != nil || len(expectedDigest) != sha256.Size || hex.EncodeToString(expectedDigest) != fixture.ExpectedDigest {
		t.Fatal("invalid independently captured Reference privacy archive digest")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference privacy download loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("invalid original Reference privacy session policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original Reference privacy session scope")
	}
	original, err := http.ParseSetCookie(fixture.OriginalCookie)
	if err != nil || !referenceRefreshCookieScope(original, attributes) {
		t.Fatal("invalid original Reference privacy cookie custody")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original Reference privacy session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original Reference privacy synchronizer")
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
	statusURL := origin.String() + "/v1/privacy-export/status?jobID=" + url.QueryEscape(string(fixture.JobID))
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, statusURL, nil)
	if err != nil {
		t.Fatal("cannot construct real Reference privacy status observation")
	}
	get.Header.Set("Origin", fixture.Origin)
	get.AddCookie(original)
	current, err := client.Do(get)
	if err != nil || current == nil {
		t.Fatal("real Reference privacy status observation did not return a response")
	}
	var observed struct {
		Status  string `json:"status"`
		Version uint64 `json:"version"`
	}
	if readReferenceConsumerJSON(current, &observed) != nil || !referenceAdminInventoryHTTPS(current, statusURL, http.MethodGet) ||
		current.StatusCode != http.StatusOK || observed.Status != "ready" || observed.Version != fixture.ExpectedVersion ||
		len(current.Header.Values("Set-Cookie")) != 0 || len(current.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("original privacy cookie did not prove current native ready-export authority")
	}
	// This native authenticated owner read proves transferred original custody
	// for this listener; only its delivered cookie metadata is adopted, not a
	// synthetic authentication response or a newly generated credential.
	adoption := *current
	adoption.Header = current.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.OriginalCookie)
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original Reference privacy session metadata")
	}

	response, err := identitytest.IdentitytestPrivacyExportDownload(t, ctx, identitytest.PrivacyExportDownloadRequest{
		Client: client, Origin: fixture.Origin, Session: adopted, CSRF: fixture.CSRF,
		JobID: fixture.JobID, ExpectedVersion: fixture.ExpectedVersion, Audience: fixture.Audience,
	})
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("typed privacy download did not return a native HTTPS response")
	}
	defer response.Body.Close()
	if !referenceAdminInventoryHTTPS(response, origin.String()+"/v1/privacy-export/download", http.MethodPost) ||
		response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 ||
		len(response.Header.Values("Retry-After")) != 0 {
		t.Fatal("typed privacy download lost verified native response or credential-free headers")
	}
	sent := response.Request
	cookies := sent.Cookies()
	if sent.GetBody != nil || sent.ContentLength <= 0 || sent.ContentLength > 16384 || sent.URL.RawQuery != "" ||
		sent.Header.Get("Origin") != fixture.Origin || sent.Header.Get("Idempotency-Key") != "" || sent.Header.Get("X-CSRF-Token") != "" ||
		len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value ||
		sent.Header.Get("Authorization") != "" || sent.Header.Get("X-API-Key") != "" {
		t.Fatal("typed privacy download changed original cookie or native download request custody")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(fixture.ExpectedLength)+1))
	defer clear(data)
	closed := response.Body.Close()
	if err != nil || closed != nil || len(data) != fixture.ExpectedLength {
		t.Fatal("typed privacy download lost bounded complete raw archive ownership")
	}
	digest := sha256.Sum256(data)
	contentDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" ||
		response.ContentLength != int64(fixture.ExpectedLength) || response.Header.Get("Content-Length") != strconv.Itoa(fixture.ExpectedLength) ||
		hex.EncodeToString(digest[:]) != fixture.ExpectedDigest || response.Header.Get("Content-Digest") != contentDigest {
		t.Fatal("typed privacy download changed native archive bytes or exact metadata")
	}
	for _, name := range []string{"Content-Type", "Content-Length", "Content-Digest", "Cache-Control", "X-Content-Type-Options"} {
		if len(response.Header.Values(name)) != 1 {
			t.Fatal("typed privacy download duplicated native archive metadata")
		}
	}
	for _, secret := range []string{original.Value, fixture.CSRF} {
		if bytes.Contains(data, []byte(secret)) || strings.Contains(fmt.Sprint(response.Header), secret) {
			t.Fatal("typed privacy download disclosed private original custody")
		}
	}
	if client.Jar != nil {
		t.Fatal("typed privacy download adopted ambient or response custody")
	}
	t.Log("identitytest native privacy download verified")
}
