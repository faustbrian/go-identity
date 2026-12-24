//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAuthenticatedAuditExportHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		auditSearch: true, auditInvestigationIntents: true, auditExport: true, auditExportHTTPS: true,
	}, true)
}

func TestReferencePostgresEnterpriseOIDCAuditExportHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true,
		auditSearch: true, auditInvestigationIntents: true, auditExport: true, auditExportHTTPS: true,
	})
}

func TestReferencePostgresPasskeyTOTPAuditExportHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeyKeyed: true,
		passkeySessionHTTP: true, passkeyHTTP: true, passkeyTOTP: true,
		auditSearch: true, auditInvestigationIntents: true, auditExport: true, auditExportHTTPS: true,
	}, true)
}

func proveReferenceAuditExportHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookie *http.Cookie, csrf string, page reference.AuditSearchResult, record, later audit.Record, policy *referenceAuditSearchPolicy, sessionSameSite http.SameSite) {
	t.Helper()
	if client == nil || cookie == nil || !cookie.HttpOnly || policy == nil || !strings.HasPrefix(base, "https://") {
		t.Fatal("native export HTTPS witness requires TLS, the genuine original cookie and its current audit policy")
	}
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	type exportBody struct {
		InvestigationID identity.InvestigationID `json:"investigationId"`
		QueryDigest     string                   `json:"queryDigest"`
		Format          string                   `json:"format"`
		MaximumRecords  uint32                   `json:"maximumRecords"`
		MaximumBytes    uint64                   `json:"maximumBytes"`
		Reason          string                   `json:"reason"`
		Cursor          string                   `json:"cursor,omitempty"`
	}
	encodeExpected := func(row audit.Record) ([]byte, string) {
		data := []byte(fmt.Sprintf("{\"recordId\":%q,\"tenantId\":%q,\"eventType\":%q,\"occurredAt\":%q,\"fields\":[{\"name\":\"actor.id\",\"value\":%q,\"redacted\":false}]}\n",
			row.ID(), otpTenant, row.Action(), row.OccurredAt().UTC().Format(time.RFC3339Nano), row.Actor().ID()))
		digest := sha256.Sum256(data)
		return data, "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	}
	expected, expectedDigest := encodeExpected(record)
	type response struct {
		status      int
		header      http.Header
		body        []byte
		certificate []byte
	}
	post := func(requestOrigin, requestCSRF, key, cursor string) response {
		t.Helper()
		body, err := json.Marshal(exportBody{InvestigationID: page.InvestigationID, QueryDigest: hex.EncodeToString(page.QueryDigest[:]),
			Format: "jsonl", MaximumRecords: 1, MaximumBytes: 1 << 20, Reason: "reviewed", Cursor: cursor})
		if err != nil {
			t.Fatal("encode bounded retained-investigation export intent", err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/audit/export", bytes.NewReader(body))
		if err != nil {
			t.Fatal("construct original-cookie HTTPS export request", err)
		}
		request.Header.Set("Origin", requestOrigin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", requestCSRF)
		request.Header.Set("Idempotency-Key", key)
		request.AddCookie(cookie)
		out, err := transport.Do(request)
		if err != nil {
			t.Fatal("perform bounded native HTTPS audit export", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(out.Body, (1<<20)+1))
		closeErr := out.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 1<<20 || out.TLS == nil {
			t.Fatal("native HTTPS audit export lost bounded TLS response ownership", readErr, closeErr)
		}
		if out.Header.Get("Cache-Control") != "no-store" || len(out.Header.Values("Set-Cookie")) != 0 ||
			out.Header.Get("X-CSRF-Token") != "" || out.Header.Get("Retry-After") != "" {
			t.Fatal("native HTTPS export permitted caching, delivered credentials or invented a retry hint")
		}
		for _, secret := range []string{record.Subject().ID(), cookie.Value, csrf, requestCSRF} {
			if secret != "" && (bytes.Contains(data, []byte(secret)) || strings.Contains(fmt.Sprint(out.Header), secret)) {
				t.Fatal("native HTTPS export disclosed a hidden subject, original cookie or CSRF proof")
			}
		}
		var certificate []byte
		if out.TLS.HandshakeComplete && len(out.TLS.VerifiedChains) > 0 && len(out.TLS.PeerCertificates) > 0 {
			certificate = out.TLS.PeerCertificates[0].Raw
		}
		return response{status: out.StatusCode, header: out.Header.Clone(), body: data, certificate: certificate}
	}
	const firstKey = "native-audit-export-https-one-record"
	first := post(origin, csrf, firstKey, "")
	auditID := identity.AuditID(first.header.Get("X-Audit-ID"))
	cursor := first.header.Get("X-Continuation-Cursor")
	if first.status != http.StatusOK || !bytes.Equal(first.body, expected) ||
		first.header.Get("Content-Type") != "application/x-ndjson" || first.header.Get("Content-Disposition") != `attachment; filename="audit-export.jsonl"` ||
		first.header.Get("X-Content-Type-Options") != "nosniff" || first.header.Get("Content-Length") != strconv.Itoa(len(expected)) ||
		first.header.Get("Content-Digest") != expectedDigest || !auditID.Valid() || auditID == identity.AuditID(page.InvestigationID) ||
		len(first.header.Values("X-Audit-ID")) != 1 || len(first.header.Values("Content-Digest")) != 1 ||
		cursor == "" || len(cursor) > 1024 || len(first.header.Values("X-Continuation-Cursor")) != 1 {
		t.Fatal("native HTTPS export lost exact raw bytes, attachment metadata, digest, protected access or bounded continuation", first.status)
	}
	for i := range len(cursor) {
		if cursor[i] < '!' || cursor[i] > '~' {
			t.Fatal("native HTTPS export returned a noncanonical continuation header")
		}
	}
	repeated := post(origin, csrf, firstKey, "")
	if repeated.status != http.StatusOK || !bytes.Equal(repeated.body, expected) {
		t.Fatal("same-key native HTTPS retry changed its original raw export bytes", repeated.status)
	}
	for _, name := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Content-Digest", "X-Content-Type-Options", "X-Audit-ID", "X-Continuation-Cursor"} {
		if repeated.header.Get(name) != first.header.Get(name) || len(repeated.header.Values(name)) != 1 {
			t.Fatal("same-key native HTTPS retry changed its exact original export metadata", name)
		}
	}
	next := post(origin, csrf, "native-audit-export-https-continuation", cursor)
	secondExpected, secondDigest := encodeExpected(later)
	nextID := identity.AuditID(next.header.Get("X-Audit-ID"))
	if next.status != http.StatusOK || !bytes.Equal(next.body, secondExpected) || !nextID.Valid() || nextID == auditID ||
		next.header.Get("Content-Length") != strconv.Itoa(len(secondExpected)) || next.header.Get("Content-Digest") != secondDigest ||
		next.header.Get("X-Continuation-Cursor") != "" {
		t.Fatal("HTTPS continuation skipped or duplicated output, changed its digest, or retained a cursor after the terminal row", next.status)
	}
	assertDenied := func(out response, media, body string) {
		t.Helper()
		if out.status != http.StatusForbidden || out.header.Get("Content-Type") != media || string(out.body) != body {
			t.Fatal("rejected native HTTPS export did not return only its uniform denial", out.status)
		}
		for _, name := range []string{"Content-Digest", "Content-Disposition", "X-Audit-ID", "X-Continuation-Cursor"} {
			if len(out.header.Values(name)) != 0 {
				t.Fatal("rejected native HTTPS export disclosed stream or artifact metadata", name)
			}
		}
	}
	assertDenied(post("https://not-trusted.example", csrf, firstKey, ""), "text/plain; charset=utf-8", "identity.http.origin_denied\n")
	wrongProof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal("construct unrelated original-cookie CSRF proof", err)
	}
	wrongCSRF, err := wrongProof.Reveal()
	if err != nil {
		t.Fatal("prepare unrelated CSRF proof for the HTTPS denial request", err)
	}
	assertDenied(post(origin, wrongCSRF, firstKey, ""), "application/json", "{\"error\":\"denied\"}\n")
	if binary := os.Getenv("IDENTITYTEST_REFERENCE_AUDIT_EXPORT_BINARY"); binary != "" && base == origin {
		if len(first.certificate) == 0 || cookie.Raw == "" {
			t.Fatal("external audit export requires original Set-Cookie metadata and the verified HTTPS certificate")
		}
		// Reuse the already committed first artifact and the already exercised
		// wrong-CSRF denial. The child adds no export, investigation or policy.
		certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.certificate})
		runExternalPasswordSessionConsumer(t, ctx, binary, "^TestReferenceAuditExportLoopback$",
			"IDENTITYTEST_REFERENCE_AUDIT_EXPORT_STDIN=1", "identitytest native audit export verified", struct {
				Origin, Certificate, OriginalCookie, CSRF, WrongCSRF, RequestKey string
				InvestigationID                                                  identity.InvestigationID
				QueryDigest, ExpectedDigest, AuditID, Cursor                     string
				ExpectedLength, SessionSameSite                                  int
			}{base, string(certificate), cookie.Raw, csrf, wrongCSRF, firstKey,
				page.InvestigationID, hex.EncodeToString(page.QueryDigest[:]), expectedDigest, string(auditID), cursor, len(expected), int(sessionSameSite)})
	}
	policy.mu.Lock()
	policy.exportDenyEvent = true
	policy.mu.Unlock()
	t.Cleanup(func() {
		policy.mu.Lock()
		policy.exportDenyEvent = false
		policy.mu.Unlock()
	})
	denied := post(origin, csrf, firstKey, "")
	policy.mu.Lock()
	policy.exportDenyEvent = false
	policy.mu.Unlock()
	assertDenied(denied, "application/json", "{\"error\":\"denied\"}\n")
}

// referenceSessionSameSite is the configured native session cookie's SameSite,
// the exact oracle an isolated consumer checks the transferred cookie against.
func referenceSessionSameSite(t *testing.T, c reference.StoreConfiguration) http.SameSite {
	t.Helper()
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || attributes.SameSite != http.SameSiteStrictMode && attributes.SameSite != http.SameSiteLaxMode {
		t.Fatal("Reference session cookie policy must select SameSite Strict or Lax", err)
	}
	return attributes.SameSite
}
