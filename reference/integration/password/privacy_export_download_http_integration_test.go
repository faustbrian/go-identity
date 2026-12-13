//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

// This exercises the real selected HTTPS router in process, with native
// session, issuance, atomic rate, grant, journal and portable archive owners.
// It does not claim socket/browser interoperability or full export-worker coverage.
func proveNativePrivacyDownloadHTTP(t *testing.T, ctx context.Context, pool *database.Pool, issuer *sessionpg.PrivacyDownloadIssuer, statusOwner *sessionpg.PrivacyExportStatusReader, issueRequest sessionpg.PrivacyDownloadIssueRequest, downloader *reference.PortablePrivacyDownloader, audience, cookieWire, csrfWire string, plaintext []byte, digest [32]byte, consumer *nativePrivacyDownloadConsumer) {
	t.Helper()
	if len(plaintext) == 0 || !json.Valid(plaintext) || digest != sha256.Sum256(plaintext) || cookieWire == "" {
		t.Fatal("HTTP download requires the exact original canonical plaintext and cookie")
	}
	origin, err := url.Parse(issueRequest.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" {
		t.Fatal("HTTP download requires the original HTTPS origin", err)
	}
	if csrfWire == "" {
		t.Fatal("HTTP download requires the transferred original synchronizer")
	}
	for _, migration := range []ratepg.Migration{ratepg.SchemaMigration(), ratepg.AtomicSchemaMigration()} {
		if _, err := pool.Raw().Exec(ctx, migration.Up); err != nil {
			t.Fatal("install native strict atomic HTTP admission schema", err)
		}
	}
	backend, err := ratepg.NewStrict(pool.Raw(), ratepg.StrictOptions{Options: ratepg.Options{
		Timeout: time.Second, LockTimeout: time.Second, Clock: ratepg.ServerClock,
	}, RollbackTimeout: time.Second})
	if err != nil {
		t.Fatal("compose native primary rate owner", err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: backend, Namespace: "privacy-download-http-native", Key: [32]byte{105}, Now: time.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal("compose shared native secret admission", err)
	}
	defer rate.Close()
	atomicCount := func() int {
		t.Helper()
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.rate_limit_atomic_commands`).Scan(&count); err != nil {
			t.Fatal("read native atomic admission receipts", err)
		}
		return count
	}
	initialAdmissions := atomicCount()
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	network := identityhttp.NetworkConfig{
		Limits:               identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 16, MaximumDepth: 4},
		MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: origin.Hostname(), TenantID: issueRequest.Source.TenantID}},
	}
	policy := identityhttp.TransportPolicy{Network: network, HandlerTimeout: 5 * time.Second,
		Document: identityhttp.DocumentConfig{Title: "Native portable privacy download", Version: "1"}}
	config := reference.PrivacyDownloadHTTPConfig{
		Network: network, Origin: identityhttp.Origin(issueRequest.Origin), Audience: audience,
		Cookie: cookie, Rate: rate, Now: time.Now, MaximumDuration: policy.HandlerTimeout, Issuer: issuer, Downloader: downloader,
	}
	mismatch := config
	mismatch.Audience = "foreign-privacy-audience"
	if rejected, err := reference.NewPrivacyDownloadHTTPFeature(mismatch); err == nil || len(rejected.Operations()) != 0 {
		t.Fatal("mismatched native audience advertised a browser operation")
	}
	feature, err := reference.NewPrivacyDownloadHTTPFeature(config)
	if err != nil {
		t.Fatal("compose real Reference privacy HTTP owners", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(operations) != 2 {
		t.Fatal("select both real privacy operations", err)
	}
	router, document, err := identityhttp.NewRouter(policy, operations, nil)
	if err != nil || document.Version() != "3.1.1" || len(document.Operations()) != 2 {
		t.Fatal("compose native documented security router", err)
	}
	proveSelectedPrivacyExportHTTPStatus(t, ctx, policy, config, router, statusOwner, issueRequest, cookieWire, atomicCount)
	if consumer != nil {
		config.Status = statusOwner
		proveNativePrivacyDownloadConsumer(t, ctx, pool, policy, config, issueRequest, cookieWire, csrfWire, len(plaintext), digest, consumer)
		return
	}
	const issuePath = "/v1/privacy-export/download-capability-issue"
	const downloadPath = "/v1/privacy-export/download"
	var metadata struct {
		Paths map[string]map[string]struct {
			OperationID string                     `json:"operationId"`
			Responses   map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &metadata); err != nil ||
		metadata.Paths[issuePath]["post"].OperationID != "identity.privacy-export.download-capability-issue" ||
		metadata.Paths[downloadPath]["post"].OperationID != "identity.privacy-export.download" ||
		!bytes.Contains(metadata.Paths[downloadPath]["post"].Responses["200"], []byte("Content-Digest")) ||
		!bytes.Contains(metadata.Paths[downloadPath]["post"].Responses["200"], []byte("Content-Length")) {
		t.Fatal("selected OpenAPI lost exact issue/download paths or plaintext response metadata", err)
	}
	encode := func(value any) []byte {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal("encode browser request", err)
		}
		return wire
	}
	request := func(path string, body []byte) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)).WithContext(ctx)
		r.Host, r.RemoteAddr, r.TLS = origin.Host, "198.51.100.87:1234", &tls.ConnectionState{}
		r.Header.Set("Origin", issueRequest.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookieWire})
		return r
	}
	serve := func(handler http.Handler, r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	assertDenied := func(t *testing.T, w *httptest.ResponseRecorder, status int) {
		t.Helper()
		var failure map[string]string
		redactedJSON := json.Unmarshal(w.Body.Bytes(), &failure) == nil && len(failure) == 1 && failure["error"] != ""
		redactedOrigin := w.Body.String() == "identity.http.origin_denied\n"
		if w.Code != status || w.Header().Get("Content-Digest") != "" ||
			(!redactedJSON && !redactedOrigin) ||
			len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("denied HTTP request released archive bytes, digest, capability or cookie", w.Code)
		}
	}
	issueBody := encode(map[string]any{"jobID": string(issueRequest.ExportID), "expectedVersion": issueRequest.PublicationGeneration, "audience": audience})
	issue := func() *http.Request {
		r := request(issuePath, issueBody)
		r.Header.Set("X-CSRF-Token", csrfWire)
		return r
	}
	empty, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	unselected, disabledDocument, err := identityhttp.NewRouter(policy, empty, nil)
	if err != nil || len(disabledDocument.Operations()) != 0 {
		t.Fatal("compose router without privacy selection", err)
	}
	assertDenied(t, serve(unselected, issue()), http.StatusNotFound)
	assertDenied(t, serve(unselected, request(downloadPath, []byte(`{}`))), http.StatusNotFound)

	grantCount := func(t *testing.T) int {
		t.Helper()
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose=$2`,
			string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose).Scan(&count); err != nil {
			t.Fatal("read real download issuance count", err)
		}
		return count
	}
	before := grantCount(t)
	foreignCSRF, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	foreignCSRFValue, err := foreignCSRF.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"foreign origin", func(r *http.Request) { r.Header.Set("Origin", "https://another.example.test") }, http.StatusForbidden},
		{"missing synchronizer", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusForbidden},
		{"foreign stored synchronizer", func(r *http.Request) { r.Header.Set("X-CSRF-Token", foreignCSRFValue) }, http.StatusForbidden},
		{"retry key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "privacy-issue-retry") }, http.StatusBadRequest},
	} {
		t.Run("HTTP issuance denies "+variant.name, func(t *testing.T) {
			r := issue()
			variant.change(r)
			assertDenied(t, serve(router, r), variant.status)
			if grantCount(t) != before {
				t.Fatal("denied browser custody changed durable grants")
			}
		})
	}
	w := serve(router, issue())
	var issued struct {
		Capability string    `json:"capability"`
		ExpiresAt  time.Time `json:"expiresAt"`
		Version    uint64    `json:"version"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil || w.Code != http.StatusOK || issued.Capability == "" ||
		!time.Now().Before(issued.ExpiresAt) || issued.Version != issueRequest.PublicationGeneration || grantCount(t) != before+1 ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Digest") != "" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("HTTP issuance did not acknowledge one new durable bounded capability", w.Code, err)
	}
	downloadBody := encode(map[string]string{"jobID": string(issueRequest.ExportID), "capability": issued.Capability})
	defer clear(downloadBody)
	var originCommand string
	if err := pool.Raw().QueryRow(ctx, `SELECT origin_command_id FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND state='issued' AND superseded_by_command_id IS NULL`,
		string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose).Scan(&originCommand); err != nil || originCommand == "" {
		t.Fatal("HTTP capability lacks its original durable issuance", err)
	}
	assertGrant := func(t *testing.T, wantState string, wantUses int) string {
		t.Helper()
		var state string
		var uses int
		var command *string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,uses,command_id FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND origin_command_id=$3`, string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose,
			originCommand).Scan(&state, &uses, &command); err != nil || state != wantState || uses != wantUses {
			t.Fatal("HTTP download changed its real one-use state", state, uses, err)
		}
		if wantUses == 0 {
			if command != nil {
				t.Fatal("denied HTTP download installed a spend command")
			}
			return ""
		}
		if command == nil || *command == "" {
			t.Fatal("successful HTTP download lacks its durable spend command")
		}
		return *command
	}
	assertGrant(t, "issued", 0)
	wrongGeneration := encode(map[string]any{"jobID": string(issueRequest.ExportID), "capability": issued.Capability, "expectedVersion": issueRequest.PublicationGeneration})
	defer clear(wrongGeneration)
	assertDenied(t, serve(router, request(downloadPath, wrongGeneration)), http.StatusBadRequest)
	assertGrant(t, "issued", 0)
	for _, variant := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"foreign origin", func(r *http.Request) { r.Header.Set("Origin", "https://another.example.test") }, http.StatusForbidden},
		{"retry key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "privacy-download-retry") }, http.StatusBadRequest},
	} {
		t.Run("HTTP download denies "+variant.name, func(t *testing.T) {
			r := request(downloadPath, downloadBody)
			variant.change(r)
			assertDenied(t, serve(router, r), variant.status)
			assertGrant(t, "issued", 0)
		})
	}
	r := request(downloadPath, downloadBody)
	if r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("Idempotency-Key") != "" {
		t.Fatal("download fixture added a synchronizer or retry key")
	}
	w = serve(router, r)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), plaintext) ||
		w.Header().Get("Content-Type") != "application/json" || len(w.Header().Values("Content-Length")) != 1 || w.Header().Get("Content-Length") != strconv.Itoa(len(plaintext)) ||
		len(w.Header().Values("Content-Digest")) != 1 || w.Header().Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("HTTP download did not stream the exact canonical plaintext and whole-document digest once", w.Code)
	}
	consumption := assertGrant(t, "finalized", 1)
	commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(consumption)
	if err != nil {
		t.Fatal("decode original HTTP spend command", err)
	}
	var receipt []byte
	var state string
	var audits int
	if err := pool.Raw().QueryRow(ctx, `SELECT state,result FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`,
		string(issueRequest.Source.TenantID), commandBytes).Scan(&state, &receipt); err != nil || state != "committed" || len(receipt) == 0 {
		t.Fatal("HTTP stream lacks its original committed native receipt", state, err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$1 AND command_id=$2`,
		string(issueRequest.Source.TenantID), commandBytes).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("HTTP stream lacks its exact committed native audit", audits, err)
	}
	assertDenied(t, serve(router, request(downloadPath, downloadBody)), http.StatusForbidden)
	if assertGrant(t, "finalized", 1) != consumption {
		t.Fatal("HTTP replay replaced the original spend command")
	}
	var replayReceipt []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT result FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`,
		string(issueRequest.Source.TenantID), commandBytes).Scan(&replayReceipt); err != nil || !bytes.Equal(replayReceipt, receipt) {
		t.Fatal("HTTP replay changed the original committed receipt", err)
	}
	if atomicCount() <= initialAdmissions {
		t.Fatal("real HTTP requests bypassed native atomic admission")
	}
}
