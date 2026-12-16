//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type referenceDirectoryPublishedArchive struct {
	staged               referenceStagedPrivacyExport
	evidence             identity.PrivacyExportEvidenceKey
	object               kernel.PrivacyExportWorkerObjectID
	seal                 kernel.PrivacyExportWorkerObjectSealRecord
	manifest             identity.PrivacyExportSealedManifestRecordV1
	root, staging        *os.Root
	crypto               *envelope.Service
	referenceKey         string
	expected, ciphertext []byte
	info                 os.FileInfo
}

type referenceDirectoryDownloadPolicy struct {
	user identity.UserID
	job  identity.PrivacyExportJobID
}

func (p referenceDirectoryDownloadPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := d.Request
	outcome := authorization.Deny
	allowed := r.Action == "identity.privacy-export.download-capability-issue" || r.Action == "identity.privacy-export.download"
	if d.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser &&
		r.Subject.ID == authorization.SubjectID(p.user) && r.Resource.Type == "privacy_export" &&
		r.Resource.ID == authorization.ResourceID(p.job) && allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

// Consume the exact published object before its existing private roots close.
// The original member cookie/CSRF are borrowed unchanged; no session, ready
// record, archive, capability or original admission is fabricated or replaced.
func proveReferenceOrganizationDirectoryArchiveDownload(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, member organizationTestHuman, artifact referenceDirectoryPublishedArchive) {
	t.Helper()
	lease, valid := artifact.staged.Lease.Record()
	if !valid || lease.Job.UserID != member.user || len(member.cookies) != 1 || member.csrf == "" ||
		artifact.manifest.ExportID != lease.Job.ExportID || artifact.manifest.Digest != artifact.seal.ManifestDigest {
		t.Fatal("download requires the same original member and published paired archive")
	}
	network := httptest.NewUnstartedServer(nil)
	defer network.Close()
	origin := "https://" + network.Listener.Addr().String()
	const audience = "reference-directory-privacy-download"
	issuerConfig := c.PasswordSignup.Issuer
	issuerConfig.Audience = audience
	signer, err := capabilitypg.NewIssuer(issuerConfig)
	if err != nil {
		t.Fatal("compose existing native capability signer for paired download", err)
	}
	preparation, err := capabilitypg.NewIssuancePreparationCodec(signer, c.PasswordSignup.Preparation)
	if err != nil {
		t.Fatal("compose existing native download issuance preparation", err)
	}
	policy := referenceDirectoryDownloadPolicy{user: member.user, job: lease.Job.ExportID}
	// Reference's session composer supplies this same execution clock; its
	// configuration deliberately leaves Validation.Clock unset until composition.
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	source := sessionpg.SessionServiceConfig{Repository: c.PasswordSignin.Native.Session,
		Profile: c.PasswordSignin.Native.Profile, Validation: validation}
	issuer, err := sessionpg.NewPrivacyDownloadIssuer(f.pool, sessionpg.PrivacyDownloadIssuerConfig{
		Coordinator: c.OTP.Coordinator, Source: source, Authorization: policy,
		PolicyID: "reference-directory-privacy-download", PolicyVersion: 9, AuditRetentionVersion: 1,
		Origin: origin, Audience: audience, Issuer: issuerConfig.Crypto.Issuer, TTL: time.Minute,
		CSRF: c.PasswordSignin.Native.CSRFKey, EvidenceKeys: []identity.PrivacyExportEvidenceKey{artifact.evidence},
		Capabilities: signer, Preparation: preparation, Envelopes: artifact.crypto,
		EnvelopeKey: artifact.referenceKey, Deployment: c.PasswordSignup.Preparation.Deployment,
	})
	if err != nil {
		t.Fatal("compose original-cookie native download issuer", err)
	}
	storage, err := reference.NewLocalPrivacyDownloadStorage(artifact.root)
	if err != nil {
		t.Fatal(err)
	}
	native, err := sessionpg.NewPrivacyDownloader(f.pool, sessionpg.PrivacyDownloaderConfig{
		Coordinator: c.OTP.Coordinator, Source: source, Authorization: policy,
		PolicyID: "reference-directory-privacy-download", PolicyVersion: 9, AuditRetentionVersion: 1,
		Origin: origin, Audience: audience, Issuer: issuerConfig.Crypto.Issuer,
		EvidenceKeys: []identity.PrivacyExportEvidenceKey{artifact.evidence}, Capabilities: signer, Storage: storage,
	})
	if err != nil {
		t.Fatal("compose native paired archive downloader", err)
	}
	portable, err := reference.NewPortablePrivacyDownloader(native, artifact.staging, artifact.crypto, map[uint32]string{1: artifact.referenceKey})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := ratepg.NewStrict(f.pool.Raw(), ratepg.StrictOptions{Options: ratepg.Options{
		Timeout: c.HTTPRate.Timeout, LockTimeout: c.HTTPRate.LockTimeout, Clock: ratepg.ServerClock,
	}, RollbackTimeout: c.HTTPRate.RollbackTimeout})
	if err != nil {
		t.Fatal("borrow existing primary strict HTTP admission", err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: backend, Namespace: "reference-directory-privacy-download", Key: [32]byte{0xed},
		Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rate.Close()
	transport := identityhttp.TransportPolicy{Network: identityhttp.NetworkConfig{
		Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 16384,
			MaximumDecodedBytes: 16384, MaximumFields: 16, MaximumDepth: 4},
		MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "127.0.0.1", TenantID: otpTenant}},
	}, HandlerTimeout: 5 * time.Second, Document: identityhttp.DocumentConfig{Title: "Paired archive download", Version: "1"}}
	feature, err := reference.NewPrivacyDownloadHTTPFeature(reference.PrivacyDownloadHTTPConfig{
		Network: transport.Network, Origin: identityhttp.Origin(origin), Audience: audience,
		Cookie: c.Session.Native.Cookie, Rate: rate, Now: time.Now, MaximumDuration: transport.HandlerTimeout,
		Issuer: issuer, Downloader: portable,
	})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	router, _, err := identityhttp.NewRouter(transport, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	network.Config.Handler = router
	network.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	network.StartTLS()
	client := network.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// Signed capability windows use whole seconds, unlike native object times.
	created := time.UnixMicro(artifact.manifest.CreatedAtMicroseconds)
	boundary := created.Truncate(time.Second).Add(time.Second)
	if delay := time.Until(boundary); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	post := func(path string, value any, csrf string, maximum int64) ([]byte, http.Header) {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.GetBody = nil
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		request.AddCookie(member.cookies[0])
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("original paired archive HTTP operation failed", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, maximum+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || int64(len(body)) > maximum || response.StatusCode != http.StatusOK || len(response.Cookies()) != 0 {
			clear(body)
			t.Fatal("paired archive HTTP operation did not acknowledge its original result", response.StatusCode, readErr, closeErr)
		}
		return body, response.Header
	}
	issueBody, _ := post("/v1/privacy-export/download-capability-issue", map[string]any{
		"jobID": string(lease.Job.ExportID), "expectedVersion": lease.Generation, "audience": audience,
	}, member.csrf, 16384)
	defer clear(issueBody)
	var issued struct {
		Capability string `json:"capability"`
		Version    uint64 `json:"version"`
	}
	if json.Unmarshal(issueBody, &issued) != nil || issued.Capability == "" || issued.Version != lease.Generation {
		t.Fatal("native issuance lost the original paired job generation")
	}
	body, headers := post("/v1/privacy-export/download", map[string]string{
		"jobID": string(lease.Job.ExportID), "capability": issued.Capability,
	}, "", int64(len(artifact.expected)))
	defer clear(body)
	digest := sha256.Sum256(artifact.expected)
	if !bytes.Equal(body, artifact.expected) || headers.Get("Content-Length") != strconv.Itoa(len(artifact.expected)) ||
		headers.Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" ||
		headers.Get("Content-Type") != "application/json" || headers.Get("Cache-Control") != "no-store" || headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("HTTPS did not return the exact original canonical paired archive")
	}
	var count, uses, audits int
	var state, spend string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*),min(state),min(uses),min(command_id)
 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.privacy-export.download'`,
		string(lease.Job.TenantID), string(member.user)).Scan(&count, &state, &uses, &spend); err != nil || count != 1 || state != "finalized" || uses != 1 {
		t.Fatal("paired HTTP download did not retain exactly one native finalized grant", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(spend)
	if err != nil {
		t.Fatal("native paired download spend has no canonical command")
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT c.state,(SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=c.command_id)
 FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id=$2`, string(lease.Job.TenantID), command).Scan(&state, &audits); err != nil || state != "committed" || audits != 1 {
		t.Fatal("paired HTTP download lost its native committed spend or audit", err)
	}
	after, readErr := artifact.root.ReadFile("object-" + string(artifact.object))
	info, statErr := artifact.root.Stat("object-" + string(artifact.object))
	if readErr != nil || statErr != nil || !bytes.Equal(after, artifact.ciphertext) || !os.SameFile(info, artifact.info) {
		t.Fatal("HTTP download replaced its exact original published object", readErr, statErr)
	}
	var manifest []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT manifest_record FROM identity.privacy_export_objects
 WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND object_id=$4 AND status='published'`, string(lease.Job.TenantID),
		string(member.user), string(lease.Job.ExportID), string(artifact.object)).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	wantManifest, err := json.Marshal(artifact.manifest)
	if err != nil || !bytes.Equal(manifest, wantManifest) {
		t.Fatal("HTTP download changed its exact signed publication manifest", err)
	}
	if files, err := fs.ReadDir(artifact.staging.FS(), "."); err != nil || len(files) != 0 {
		t.Fatal("paired download retained private response staging files", err)
	}
}
