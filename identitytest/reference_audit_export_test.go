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
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceAuditExportLoopback consumes the native parent's original
// password/TOTP investigator session and already committed first export intent.
// Explicit same-key recovery reuses that artifact without creating new export
// effects; the parent's existing wrong-CSRF selection proves a uniform denial.
// The private pipe carries metadata, never exported audit records. The native
// parent retains exact byte, continuation and current-policy denial assertions.
func TestReferenceAuditExportLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_AUDIT_EXPORT_STDIN") != "1" {
		t.Skip("no isolated Reference audit export fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OriginalCookie, CSRF, WrongCSRF, RequestKey string
		InvestigationID                                                  identity.InvestigationID
		QueryDigest, ExpectedDigest, AuditID, Cursor                     string
		ExpectedLength                                                   int
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(fixture.OriginalCookie) > 9216 || !fixture.InvestigationID.Valid() || !identity.AuditID(fixture.AuditID).Valid() ||
		fixture.ExpectedLength <= 0 || fixture.ExpectedLength > 1<<20 || fixture.ExpectedDigest == "" || fixture.Cursor == "" || len(fixture.Cursor) > 1024 {
		t.Fatal("invalid isolated Reference audit export fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference audit export loopback trust")
	}
	queryDigest, err := hex.DecodeString(fixture.QueryDigest)
	if err != nil || len(queryDigest) != 32 || hex.EncodeToString(queryDigest) != fixture.QueryDigest {
		t.Fatal("invalid original Reference audit query digest")
	}
	original, err := http.ParseSetCookie(fixture.OriginalCookie)
	if err != nil {
		t.Fatal("invalid original Reference audit cookie custody")
	}
	// The parent exports from its password journey, whose session cookie is
	// SameSite=Strict, and from its enterprise OIDC journey, which selects
	// SameSite=Lax so the provider callback can carry it. Accept exactly the
	// session scope of either Reference policy; any other attribute refuses.
	var policy session.CookiePolicy
	for _, mode := range []http.SameSite{http.SameSiteStrictMode, http.SameSiteLaxMode} {
		candidate, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: mode})
		if err != nil {
			t.Fatal("invalid original Reference audit session policy")
		}
		attributes, err := candidate.DeletionAttributes()
		if err != nil {
			t.Fatal("invalid original Reference audit session scope")
		}
		if referenceRefreshCookieScope(original, attributes) {
			policy = candidate
		}
	}
	if policy == (session.CookiePolicy{}) {
		t.Fatal("invalid original Reference audit cookie custody")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original Reference audit session credential")
	}
	for _, proof := range []string{fixture.CSRF, fixture.WrongCSRF} {
		if _, err := session.ParseCSRFToken(proof); err != nil {
			t.Fatal("invalid original Reference audit synchronizer selection")
		}
	}
	if fixture.CSRF == fixture.WrongCSRF {
		t.Fatal("Reference audit denial requires the native unrelated synchronizer")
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
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct real Reference audit session observation")
	}
	get.Header.Set("Origin", fixture.Origin)
	get.AddCookie(original)
	current, err := client.Do(get)
	if err != nil || current == nil {
		t.Fatal("real Reference audit session observation did not return a response")
	}
	var observed referenceSessionProjection
	if readReferenceConsumerJSON(current, &observed) != nil || !referenceAdminInventoryHTTPS(current, origin.String()+"/v1/session/get", http.MethodGet) ||
		current.StatusCode != http.StatusOK || !observed.Authenticated || observed.Session == nil || observed.Session.ID == "" ||
		observed.Principal == nil || observed.Principal.TenantID == "" || observed.Principal.UserID == "" ||
		len(current.Header.Values("Set-Cookie")) != 0 || len(current.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("original audit cookie did not prove current native authenticated session authority")
	}
	// The verified authenticated GET binds transferred original response
	// metadata to this listener; adoption does not manufacture authentication.
	adoption := *current
	adoption.Header = current.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.OriginalCookie)
	signinURL := *origin
	signinURL.Path = "/v1/password/signin"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original Reference audit session metadata")
	}
	request := identitytest.AuditExportRequest{Client: client, Origin: fixture.Origin, Session: adopted, CSRF: fixture.CSRF,
		RequestKey: fixture.RequestKey, InvestigationID: fixture.InvestigationID, ExportFormat: "jsonl", MaximumRecords: 1, MaximumBytes: 1 << 20, Reason: "reviewed"}
	copy(request.QueryDigest[:], queryDigest)
	read := func(response *http.Response, callErr error, denied bool) {
		t.Helper()
		if callErr != nil || response == nil || response.Body == nil {
			t.Fatal("typed audit export did not return a native HTTPS response")
		}
		defer response.Body.Close()
		if !referenceAdminInventoryHTTPS(response, origin.String()+"/v1/audit/export", http.MethodPost) ||
			response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Retry-After")) != 0 {
			t.Fatal("typed audit export lost verified native response or credential-free headers")
		}
		sent := response.Request
		cookies := sent.Cookies()
		if sent.GetBody != nil || sent.ContentLength <= 0 || sent.ContentLength > 4096 || sent.URL.RawQuery != "" ||
			sent.Header.Get("Origin") != fixture.Origin || sent.Header.Get("Idempotency-Key") != fixture.RequestKey || sent.Header.Get("X-CSRF-Token") != request.CSRF ||
			len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value || sent.Header.Get("Authorization") != "" || sent.Header.Get("X-API-Key") != "" {
			t.Fatal("typed audit export changed original native intent, key, synchronizer or cookie custody")
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		defer clear(data)
		if err != nil || len(data) > 1<<20 {
			t.Fatal("typed audit export lost bounded raw body ownership")
		}
		for _, secret := range []string{original.Value, fixture.CSRF, fixture.WrongCSRF, fixture.RequestKey} {
			if bytes.Contains(data, []byte(secret)) || strings.Contains(fmt.Sprint(response.Header), secret) {
				t.Fatal("typed audit export disclosed private original custody")
			}
		}
		if denied {
			if response.StatusCode != http.StatusForbidden || response.Header.Get("Content-Type") != "application/json" || string(data) != "{\"error\":\"denied\"}\n" {
				t.Fatal("typed audit export lost the exact native synchronizer denial")
			}
			for _, name := range []string{"Content-Digest", "Content-Disposition", "X-Audit-ID", "X-Continuation-Cursor"} {
				if len(response.Header.Values(name)) != 0 {
					t.Fatal("denied audit export disclosed artifact metadata")
				}
			}
			return
		}
		digest := sha256.Sum256(data)
		actualDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
		if response.StatusCode != http.StatusOK || len(data) != fixture.ExpectedLength || actualDigest != fixture.ExpectedDigest ||
			response.Header.Get("Content-Type") != "application/x-ndjson" || response.Header.Get("Content-Disposition") != `attachment; filename="audit-export.jsonl"` ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Content-Length") != strconv.Itoa(fixture.ExpectedLength) ||
			response.Header.Get("Content-Digest") != actualDigest || response.Header.Get("X-Audit-ID") != fixture.AuditID || response.Header.Get("X-Continuation-Cursor") != fixture.Cursor {
			t.Fatal("typed original-key audit recovery changed native raw bytes, attachment metadata or original protected access identity")
		}
		for _, name := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Content-Digest", "X-Audit-ID", "X-Continuation-Cursor"} {
			if len(response.Header.Values(name)) != 1 {
				t.Fatal("typed audit export duplicated native attachment metadata")
			}
		}
	}
	for range 2 {
		response, err := identitytest.IdentitytestAuditExport(t, ctx, request)
		read(response, err, false)
	}
	request.CSRF = fixture.WrongCSRF
	response, err := identitytest.IdentitytestAuditExport(t, ctx, request)
	read(response, err, true)
	if client.Jar != nil {
		t.Fatal("typed audit export adopted ambient or response custody")
	}
	t.Log("identitytest native audit export verified")
}
