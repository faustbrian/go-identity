//go:build integration

package reference_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresAPIKeyValkeyModernAndLegacyCoexist(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	f := newReferenceAPIKeyAccountBlockFixture(t, ctx)
	owner := registerReferenceOrganizationHuman(t, ctx, f.client, f.origin, f.origin, f.features, f.workers, f.messages, "valkey-legacy-owner")
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	c := f.config
	configureReferenceAPIKey(t, &c, f.origin)
	configureReferenceAPIKeyValkeyQuota(t, &c)
	legacySpec := c.APIKey.Configuration.Spec()
	legacySpec.ID, legacySpec.Revision = "reference-legacy", 7
	legacySpec.Algorithm, legacySpec.State = apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly
	legacySpec.Quota, legacySpec.TokenBucket = apikey.QuotaUnlimited, apikey.TokenBucketPolicy{}
	legacy, err := apikey.NewConfiguration(legacySpec)
	if err != nil {
		t.Fatal(err)
	}
	c.APIKey.LegacyConfiguration = legacy
	const canonical apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	c.APIKey.ValidateCanonicalKeyID = func(ctx context.Context, id apikey.KeyID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != canonical {
			return apikey.ErrInvalid
		}
		return nil
	}
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	signin.MFA, signin.TOTP = nil, nil
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	c.UserStatusAdministration, c.HTTPUserStatusAdministration = nil, nil
	c.PasswordVerification, c.PasswordChange, c.HTTPPasswordVerification, c.HTTPPasswordChange = nil, nil, nil, nil
	c.MFAEnrollment, c.HTTPMFAEnrollment, c.HTTPMFA = nil, nil, nil
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, c, f.deps, []deliverypg.WorkerConfig{f.worker})
	request := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"identity/apikey/postgres"})
	request.CommandID, request.IdempotencyKey = "migration_apikey_cache_legacy_0001", key("apply-api-key-cache-legacy")
	if out, err := nativeStores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("coexisting native API-key migrations", err)
	}
	db := stdlib.OpenDBFromPool(f.live.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_api_key_quotas")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.QuotaMigrationSource{Version: 7101}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runner.Up(ctx); err != nil || len(out.Records()) != 1 {
		t.Fatal("coexisting modern quota prerequisite", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal("coexisting native graph initialization", err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, f.origin, owner.user, "valkey-legacy-owner@example.invalid")
	issued, err := native.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key("reference-cache-modern-key"), Name: "Modern key alongside legacy", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine coexisting modern issuance", err)
	}
	modernRecord, ok := issued.Record()
	if !ok {
		t.Fatal("coexisting modern record absent")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original modern reveal unavailable")
	}
	modernSecret, err := apikey.ParseSecret(wire)
	wire = ""
	if err != nil {
		t.Fatal(err)
	}
	// This is an existing bare key: only its digest and original metadata enter
	// the native import. No modern prefix, plaintext import or reissuance exists.
	bare := "historical-bare-" + string(commandIDForReference(t))
	legacySecret, err := apikey.ParseLegacySecret(bare)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := apikey.NewLegacyDigest(sha256.Sum256([]byte(bare)))
	if err != nil {
		t.Fatal(err)
	}
	legacyRecord := modernRecord
	legacyRecord.ID, legacyRecord.RootID = canonical, canonical
	legacyRecord.ConfigurationID, legacyRecord.ConfigurationRevision = legacySpec.ID, legacySpec.Revision
	legacyRecord.Version, legacyRecord.AuthorityVersion, legacyRecord.RootVersion = 3, 2, 2
	legacyRecord.CreatedAt = time.Now().UTC().Add(-500 * 24 * time.Hour).Truncate(time.Microsecond)
	legacyRecord.ExpiresAt = time.Now().UTC().Add(500 * 24 * time.Hour).Truncate(time.Microsecond)
	if out, err := native.Import(ctx, apikey.ImportRequest{Authentication: caller, IdempotencyKey: key("reference-cache-legacy-import"), Record: legacyRecord, Digest: digest, SourceID: "reference-import-source", SourceVersion: 7, Network: "127.0.0.1"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Binding.RecordID != string(canonical) {
		t.Fatal("coexisting digest-only import", err)
	}
	observeModern := selectReferenceAPIKeyValkeyProjection(t, &c, f.live, owner.user)
	_, selectedFeatures := composeReferenceAPIKeyGraph(t, c, f.deps, []deliverypg.WorkerConfig{f.worker})
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal("modern projection with explicit native legacy configuration", err)
	}
	selected, err := selectedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	modernSpec := c.APIKey.Configuration.Spec()
	modernRequest := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: modernSpec.ID, ConfigurationRevision: modernSpec.Revision, Candidate: modernRecord.ID, Secret: modernSecret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	modern, err := selected.VerifyAndConsume(ctx, modernRequest)
	if err != nil || modern.Validate() != nil || modern.Result == nil || modern.Quota == nil || modern.Quota.Remaining != 5 {
		t.Fatal("coexisting modern projection lost native verification/debit", err)
	}
	expiry, err := observeModern(ctx, *modern.Result)
	if err != nil || expiry.IsZero() {
		t.Fatal("modern projection not physically present", err)
	}
	entries := referenceOwnedValkeyEntryCount(t, ctx)
	if entries != 1 {
		t.Fatal("coexistence requires an otherwise empty owned Valkey fixture")
	}
	legacyRequest := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: legacySpec.ID, ConfigurationRevision: legacySpec.Revision, Candidate: canonical, LegacySecret: legacySecret, RequiredPermissions: []string{"invoice.read"}}
	original, err := selected.VerifyAndConsume(ctx, legacyRequest)
	if err != nil || original.Validate() != nil || original.State != apikey.VerificationAttemptNotApplicable || original.Quota != nil || original.Result == nil || original.Result.ValidateAt(legacy, time.Now()) != nil || original.Result.Record.ID != canonical || original.Result.Record.Version != 3 || original.Result.Record.Owner != legacyRecord.Owner || original.Result.Record.CreatedAt != legacyRecord.CreatedAt || original.Result.Record.ExpiresAt != legacyRecord.ExpiresAt {
		t.Fatal("projection selection changed the imported bare-key native result", err)
	}
	assertOriginal := func(out apikey.AtomicVerificationResult, err error) {
		t.Helper()
		if err != nil || out.Validate() != nil || out.Result == nil || out.AttemptID != original.AttemptID || out.Fingerprint != original.Fingerprint || out.Original != original.Original || out.State != original.State || out.Quota != nil || out.Result.ReadStartedAt != original.Result.ReadStartedAt || out.Result.VerifiedAt != original.Result.VerifiedAt || out.Result.ValidUntil != original.Result.ValidUntil {
			t.Fatal("legacy replay/recovery changed native custody or renewed authority", err)
		}
	}
	assertOriginal(selected.VerifyAndConsume(ctx, legacyRequest))
	assertOriginal(native.VerifyAndConsume(ctx, legacyRequest))
	query := apikey.VerificationReconcileQuery{AttemptID: original.AttemptID, TenantID: otpTenant, Fingerprint: original.Fingerprint, Original: original.Original}
	assertOriginal(selected.ReconcileVerifyAndConsume(ctx, query))
	wrong := legacyRequest
	wrong.AttemptID = apikey.VerificationAttemptID(commandIDForReference(t))
	wrong.LegacySecret, _ = apikey.ParseLegacySecret(bare + "-wrong")
	if out, err := selected.VerifyAndConsume(ctx, wrong); err == nil || out.Result != nil {
		t.Fatal("selected legacy pass-through accepted wrong bare-key bytes")
	}
	if out, err := native.Revoke(ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: key("reference-cache-legacy-revoke"), KeyID: canonical, ExpectedVersion: legacyRecord.Version, Network: "127.0.0.1"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native legacy revocation failed", err)
	}
	legacyRequest.AttemptID = apikey.VerificationAttemptID(commandIDForReference(t))
	denied, selectedErr := selected.VerifyAndConsume(ctx, legacyRequest)
	nativeDenied, nativeErr := native.VerifyAndConsume(ctx, legacyRequest)
	var selectedUnknown, nativeUnknown apikey.ErrDebitOutcomeUnknown
	selectedAmbiguous, nativeAmbiguous := errors.As(selectedErr, &selectedUnknown), errors.As(nativeErr, &nativeUnknown)
	if selectedErr == nil || nativeErr == nil || selectedAmbiguous != nativeAmbiguous || errors.Is(selectedErr, apikey.ErrDenied) != errors.Is(nativeErr, apikey.ErrDenied) || denied != nativeDenied || denied.Validate() != nil || denied.Result != nil || denied.Quota != nil {
		t.Fatal("revoked legacy pass-through changed the native denial or disclosed a principal", selectedErr, nativeErr)
	}
	if got, err := observeModern(ctx, *modern.Result); err != nil || got != expiry || referenceOwnedValkeyEntryCount(t, ctx) != entries {
		t.Fatal("legacy dispatch published metadata or changed the modern physical deadline", err)
	}
	modernRequest.AttemptID = apikey.VerificationAttemptID(commandIDForReference(t))
	warm, err := selected.VerifyAndConsume(ctx, modernRequest)
	if err != nil || warm.Result == nil || warm.Quota == nil || warm.Quota.Remaining != 4 || warm.Result.ValidUntil.After(modern.Result.ValidUntil) {
		t.Fatal("legacy coexistence changed warm modern source authority/debit", err)
	}
}

// O(1) cardinality of this test's otherwise-empty, isolated TLS fixture proves
// pass-through creates no legacy entries. No key enumeration or value read runs.
func referenceOwnedValkeyEntryCount(t *testing.T, ctx context.Context) int64 {
	t.Helper()
	endpoint, err := url.Parse(os.Getenv("APIKEY_VALKEY_ENDPOINT"))
	if err != nil || (endpoint.Hostname() != "localhost" && endpoint.Hostname() != "127.0.0.1") {
		t.Fatal("owned loopback TLS fixture required")
	}
	trust, err := os.ReadFile(os.Getenv("APIKEY_VALKEY_CA_FILE"))
	if err != nil {
		t.Fatal("owned TLS trust unavailable")
	}
	password, err := os.ReadFile(os.Getenv("APIKEY_VALKEY_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("owned TLS authentication unavailable")
	}
	defer clear(password)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		t.Fatal("owned TLS trust invalid")
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	connection, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: endpoint.Hostname()}}).DialContext(bounded, "tcp", endpoint.Host)
	if err != nil {
		t.Fatal("owned TLS count connection failed")
	}
	defer connection.Close()
	deadline, _ := bounded.Deadline()
	if connection.SetDeadline(deadline) != nil {
		t.Fatal("owned TLS count deadline failed")
	}
	reader := bufio.NewReaderSize(connection, 4096)
	if _, err := fmt.Fprintf(connection, "*3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$%d\r\n%s\r\n", len(password), password); err != nil {
		t.Fatal("owned TLS authentication write failed")
	}
	if reply, err := reader.ReadString('\n'); err != nil || reply != "+OK\r\n" {
		t.Fatal("owned TLS authentication failed")
	}
	if _, err := fmt.Fprint(connection, "*1\r\n$6\r\nDBSIZE\r\n"); err != nil {
		t.Fatal("owned TLS count write failed")
	}
	reply, err := reader.ReadString('\n')
	if err != nil || len(reply) < 4 || len(reply) > 32 || reply[0] != ':' {
		t.Fatal("owned TLS count reply invalid")
	}
	count, err := strconv.ParseInt(reply[1:len(reply)-2], 10, 64)
	if err != nil || count < 0 {
		t.Fatal("owned TLS count invalid")
	}
	return count
}
