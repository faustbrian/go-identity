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
	"io"
	"net"
	"net/url"
	"os"
	"slices"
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
	observeModern, _, modernAddress := selectReferenceAPIKeyValkeyProjectionAddress(t, &c, f.live, owner.user)
	keysBefore := referenceOwnedValkeyKeys(t, ctx)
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
	// The only key this row added to the shared fixture is the modern
	// projection: legacy pass-through writes nothing anywhere.
	onlyModern := func() bool {
		added := referenceValkeyAdded(keysBefore, referenceOwnedValkeyKeys(t, ctx))
		return len(added) == 1 && added[0] == modernAddress()
	}
	if !onlyModern() {
		t.Fatal("coexistence added a key other than the modern projection")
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
	if got, err := observeModern(ctx, *modern.Result); err != nil || got != expiry || !onlyModern() {
		t.Fatal("legacy dispatch published metadata or changed the modern physical deadline", err)
	}
	modernRequest.AttemptID = apikey.VerificationAttemptID(commandIDForReference(t))
	warm, err := selected.VerifyAndConsume(ctx, modernRequest)
	if err != nil || warm.Result == nil || warm.Quota == nil || warm.Quota.Remaining != 4 || warm.Result.ValidUntil.After(modern.Result.ValidUntil) {
		t.Fatal("legacy coexistence changed warm modern source authority/debit", err)
	}
}

// referenceOwnedValkey opens one authenticated connection to the owned
// loopback TLS fixture that every reference row shares.
func referenceOwnedValkey(t *testing.T, ctx context.Context) (net.Conn, *bufio.Reader, context.CancelFunc) {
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
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	connection, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: endpoint.Hostname()}}).DialContext(bounded, "tcp", endpoint.Host)
	if err != nil {
		cancel()
		t.Fatal("owned TLS connection failed")
	}
	deadline, _ := bounded.Deadline()
	if connection.SetDeadline(deadline) != nil {
		connection.Close()
		cancel()
		t.Fatal("owned TLS deadline failed")
	}
	reader := bufio.NewReaderSize(connection, 65536)
	if _, err := fmt.Fprintf(connection, "*3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$%d\r\n%s\r\n", len(password), password); err != nil {
		connection.Close()
		cancel()
		t.Fatal("owned TLS authentication write failed")
	}
	if reply, err := reader.ReadString('\n'); err != nil || reply != "+OK\r\n" {
		connection.Close()
		cancel()
		t.Fatal("owned TLS authentication failed")
	}
	return connection, reader, func() { connection.Close(); cancel() }
}

func referenceValkeyCommand(connection net.Conn, arguments ...string) error {
	if _, err := fmt.Fprintf(connection, "*%d\r\n", len(arguments)); err != nil {
		return err
	}
	for _, argument := range arguments {
		if _, err := fmt.Fprintf(connection, "$%d\r\n%s\r\n", len(argument), argument); err != nil {
			return err
		}
	}
	return nil
}

func referenceValkeyLine(reader *bufio.Reader, kind byte) (int64, error) {
	line, err := reader.ReadString('\n')
	if err != nil || len(line) < 4 || line[0] != kind || line[len(line)-2] != '\r' {
		return 0, errors.New("invalid owned Valkey reply")
	}
	return strconv.ParseInt(line[1:len(line)-2], 10, 64)
}

func referenceValkeyBulk(reader *bufio.Reader) (string, error) {
	n, err := referenceValkeyLine(reader, '$')
	if err != nil || n < 0 || n > 4096 {
		return "", errors.New("invalid owned Valkey bulk reply")
	}
	value := make([]byte, n+2)
	if _, err := io.ReadFull(reader, value); err != nil || string(value[n:]) != "\r\n" {
		return "", errors.New("invalid owned Valkey bulk reply")
	}
	return string(value[:n]), nil
}

// referenceOwnedValkeyKeys lists every key of the shared owned fixture with
// SCAN, bounded for test-sized keyspaces. Rows compare snapshots by set
// difference, so keys left or expiring from earlier rows cannot mask a write.
func referenceOwnedValkeyKeys(t *testing.T, ctx context.Context) map[string]bool {
	t.Helper()
	connection, reader, done := referenceOwnedValkey(t, ctx)
	defer done()
	keys := map[string]bool{}
	cursor := "0"
	for {
		if err := referenceValkeyCommand(connection, "SCAN", cursor, "COUNT", "1000"); err != nil {
			t.Fatal("owned Valkey SCAN write failed")
		}
		if n, err := referenceValkeyLine(reader, '*'); err != nil || n != 2 {
			t.Fatal("owned Valkey SCAN reply invalid")
		}
		next, err := referenceValkeyBulk(reader)
		if err != nil {
			t.Fatal("owned Valkey SCAN cursor invalid")
		}
		n, err := referenceValkeyLine(reader, '*')
		if err != nil || n < 0 {
			t.Fatal("owned Valkey SCAN page invalid")
		}
		for range n {
			key, err := referenceValkeyBulk(reader)
			if err != nil {
				t.Fatal("owned Valkey SCAN key invalid")
			}
			keys[key] = true
		}
		if len(keys) > 100000 {
			t.Fatal("owned Valkey fixture exceeds the test-sized keyspace")
		}
		if next == "0" {
			return keys
		}
		cursor = next
	}
}

// referenceValkeyAdded returns the keys present now that were absent before.
func referenceValkeyAdded(before, after map[string]bool) []string {
	var added []string
	for key := range after {
		if !before[key] {
			added = append(added, key)
		}
	}
	slices.Sort(added)
	return added
}

// cleanReferenceOwnedValkey deletes on cleanup every key the row added to
// the shared fixture after before was taken. A failed delete fails the row.
func cleanReferenceOwnedValkey(t *testing.T, before map[string]bool) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		added := referenceValkeyAdded(before, referenceOwnedValkeyKeys(t, ctx))
		if len(added) == 0 {
			return
		}
		connection, reader, done := referenceOwnedValkey(t, ctx)
		defer done()
		if err := referenceValkeyCommand(connection, append([]string{"DEL"}, added...)...); err != nil {
			t.Errorf("owned Valkey cleanup write failed: %v", err)
			return
		}
		if n, err := referenceValkeyLine(reader, ':'); err != nil || n < 0 {
			t.Errorf("owned Valkey cleanup failed: %v", err)
		}
	})
}
