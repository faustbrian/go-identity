//go:build integration

package reference_test

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	apikeyvalkey "github.com/faustbrian/go-identity/apikey/valkey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// The selector supplies an exact-key, read-only observation of the task-owned
// TLS Valkey instance. Zero means absent; a positive result is its absolute
// server expiry. The observer never authenticates, debits or invalidates a key.
type referenceAPIKeyValkeyProjectionObserver func(context.Context, apikey.VerificationResult) (time.Time, error)

func TestReferencePostgresAPIKeyValkeyProjection(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyValkeyProjection: true, postgresBaseline: true})
}

// The existing signup fixture supplies the genuinely registered USER and native
// stores. Only the local selector knows Reference's selected projection config;
// this witness owns neither a replacement source nor production composition.
func proveReferenceAPIKeyValkeyConsumer(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin string, user identity.UserID, selectProjection func(*testing.T, *reference.StoreConfiguration, liveStores, identity.UserID) referenceAPIKeyValkeyProjectionObserver) {
	t.Helper()
	if selectProjection == nil {
		t.Fatal("explicit Reference USER projection selection required")
	}
	configureReferenceAPIKey(t, &c, origin)
	configureReferenceAPIKeyValkeyQuota(t, &c)
	nativeConfig := *c.APIKey
	spec := nativeConfig.Configuration.Spec()
	var err error
	if nativeConfig.Configuration.Spec().Algorithm != apikey.AlgorithmModernHMACSHA256 || nativeConfig.OrganizationOwned || nativeConfig.LegacyConfiguration != (apikey.Configuration{}) {
		t.Fatal("Reference witness requires only the modern self-user profile")
	}
	c.APIKey = &nativeConfig
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "identity/apikey/postgres"})
	request.CommandID = "migration_apikey_valkey_consumer_0001"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("apply-api-key-valkey-consumer"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := nativeStores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("Reference native API-key migration", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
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
		t.Fatal("explicit native quota prerequisite", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal("unselected native Reference graph initialization", err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, origin, user)
	key, err := identity.NewIdempotencyKey([]byte("reference-valkey-self-user-key"))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := native.Create(ctx, apikey.CreateRequest{
		Authentication: caller, IdempotencyKey: key, Name: "Reference USER projection",
		Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1",
	})
	if err != nil {
		t.Fatal("genuine Reference self-user issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().Kind != apikey.OwnerUser || record.Owner.Spec().UserID != user || record.ConfigurationID != spec.ID || record.ConfigurationRevision != spec.Revision || record.Status != apikey.KeyActive {
		t.Fatal("projection fixture lacks one genuinely issued modern self-user key")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original Reference key reveal unavailable")
	}
	secret, err := apikey.ParseSecret(wire)
	wire = ""
	if err != nil {
		t.Fatal("original modern Reference credential malformed")
	}
	attempt := func() apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{
			AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant,
			ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Candidate: record.ID,
			Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1,
		}
	}
	type persisted struct {
		balance                      int64
		observedAt                   time.Time
		effects, sessions, issuances int64
	}
	observe := func() persisted {
		t.Helper()
		var out persisted
		err := f.pool.Raw().QueryRow(ctx, `SELECT balance::bigint,observed_at,
 (SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$3),
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$4),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND user_id=$4)
 FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`,
			otpTenant, spec.ID, string(record.ID), string(user)).Scan(&out.balance, &out.observedAt, &out.effects, &out.sessions, &out.issuances)
		if err != nil {
			t.Fatal("Reference native quota and effect observation", err)
		}
		return out
	}
	assertResult := func(out apikey.AtomicVerificationResult, request apikey.AtomicVerificationRequest, remaining uint64) {
		t.Helper()
		if out.Validate() != nil || out.AttemptID != request.AttemptID || out.State != apikey.VerificationAttemptDebited || out.Outcome != identity.CommitOutcomeCommitted || out.Result == nil || out.Quota == nil || out.Quota.Remaining != remaining {
			t.Fatal("Reference verification lost one known native debit")
		}
		if out.Result.ValidateAt(nativeConfig.Configuration, time.Now()) != nil || out.Result.Record.ID != record.ID || out.Result.Owner.Spec().Kind != apikey.OwnerUser || out.Result.Owner.Spec().UserID != user || len(out.Result.Grant) != 1 || out.Result.Grant[0] != "invoice.read" {
			t.Fatal("Reference projection changed the actual self-user principal")
		}
		var effects int64
		err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND command_id=$2 AND key_id=$3 AND fingerprint=$4`,
			otpTenant, string(request.AttemptID), string(record.ID), out.Fingerprint[:]).Scan(&effects)
		if err != nil || effects != 1 {
			t.Fatal("Reference verification lacks one exact native attempt effect", err)
		}
	}
	const tokenUnits int64 = int64(time.Hour / time.Microsecond)
	assertOneDebit := func(before, after persisted, out apikey.AtomicVerificationResult) {
		t.Helper()
		elapsed := after.observedAt.Sub(before.observedAt).Microseconds()
		available := before.balance + elapsed
		if available > 6*tokenUnits {
			available = 6 * tokenUnits
		}
		if elapsed < 0 || after.balance != available-tokenUnits || after.effects != before.effects+1 || after.sessions != before.sessions || after.issuances != before.issuances || !after.observedAt.Equal(out.Quota.ObservedAt) {
			t.Fatal("Reference attempt changed other than one continuously refilled PostgreSQL debit")
		}
	}
	nativeRequest := attempt()
	nativeResult, err := native.VerifyAndConsume(ctx, nativeRequest)
	if err != nil {
		t.Fatal("unselected Reference native verification", err)
	}
	assertResult(nativeResult, nativeRequest, 5)
	before := observe()
	if before.balance != 5*tokenUnits || before.sessions == 0 || before.issuances == 0 || !before.observedAt.Equal(nativeResult.Quota.ObservedAt) {
		t.Fatal("unselected graph lacks genuine session and finite native quota preconditions")
	}

	selectedConfig := c
	observeProjection := selectProjection(t, &selectedConfig, f, user)
	if observeProjection == nil {
		t.Fatal("exact-key TLS Valkey observer required")
	}
	if selectedConfig.APIKey == nil || selectedConfig.APIKey.Valkey == nil || selectedConfig.APIKey.Configuration != nativeConfig.Configuration || selectedConfig.APIKey.OrganizationOwned || selectedConfig.APIKey.LegacyConfiguration != (apikey.Configuration{}) {
		t.Fatal("projection selection changed the native modern USER profile")
	}
	failedConfig := selectedConfig
	failedNative := *selectedConfig.APIKey
	failedProjection := *failedNative.Valkey
	failedProjection.Valkey.Endpoint = "rediss://127.0.0.1:1"
	failedNative.Valkey = &failedProjection
	failedConfig.APIKey = &failedNative
	_, failedFeatures := composeReferenceAPIKeyGraph(t, failedConfig, deps, workerConfigs)
	failed, err := failedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := failedFeatures.Initialize(ctx); err == nil {
		t.Fatal("selected missing TLS transport became ready")
	}
	var unavailable identity.UnavailableError
	if _, err := failed.VerifyAndConsume(ctx, attempt()); !errors.As(err, &unavailable) || observe() != before {
		t.Fatal("failed selected initialization silently used the native verifier", err)
	}
	selectedStores, selectedFeatures := composeReferenceAPIKeyGraph(t, selectedConfig, deps, workerConfigs)
	selected, err := selectedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selected.VerifyAndConsume(ctx, attempt()); !errors.As(err, &unavailable) || observe() != before {
		t.Fatal("uninitialized selected graph silently used the native verifier", err)
	}
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal("selected Reference PostgreSQL plus TLS Valkey initialization", err)
	}
	if expiry, err := observeProjection(ctx, *nativeResult.Result); err != nil || !expiry.IsZero() {
		t.Fatal("unselected native verification unexpectedly published a USER projection", err)
	}
	coldRequest := attempt()
	cold, err := selected.VerifyAndConsume(ctx, coldRequest)
	if err != nil {
		t.Fatal("selected Reference cold projection", err)
	}
	assertResult(cold, coldRequest, 4)
	after := observe()
	assertOneDebit(before, after, cold)
	projectionExpiry, err := observeProjection(ctx, *cold.Result)
	if err != nil || projectionExpiry.IsZero() || projectionExpiry.After(cold.Result.ValidUntil) || !time.Now().Before(projectionExpiry) {
		t.Fatal("real TLS Valkey lacks the exact still-valid USER projection", err)
	}
	assertWarm := func() {
		t.Helper()
		expiry, err := observeProjection(ctx, *cold.Result)
		if err != nil || !expiry.Equal(projectionExpiry) || !time.Now().Before(expiry) {
			t.Fatal("exact USER projection disappeared or acquired a renewed deadline", err)
		}
	}
	var lastRequest apikey.AtomicVerificationRequest
	var last apikey.AtomicVerificationResult
	for _, remaining := range []uint64{3, 2} {
		assertWarm()
		lastRequest = attempt()
		last, err = selected.VerifyAndConsume(ctx, lastRequest)
		if err != nil {
			t.Fatal("selected Reference warm NEW attempt", err)
		}
		assertResult(last, lastRequest, remaining)
		if last.AttemptID == cold.AttemptID || last.Fingerprint == cold.Fingerprint || last.Result.ValidUntil.After(cold.Result.ValidUntil) {
			t.Fatal("warm NEW attempt reused cold quota custody or renewed original authority")
		}
		before, after = after, observe()
		assertOneDebit(before, after, last)
		assertWarm()
	}
	replayed, err := selected.VerifyAndConsume(ctx, lastRequest)
	if err != nil {
		t.Fatal("selected Reference exact original retry", err)
	}
	assertResult(replayed, lastRequest, 2)
	if replayed.Fingerprint != last.Fingerprint || replayed.Original != last.Original || *replayed.Quota != *last.Quota || replayed.Result.ValidUntil.After(last.Result.ValidUntil) || observe() != after {
		t.Fatal("exact Reference retry spent quota, changed original custody or renewed authority")
	}
	assertWarm()

	// An unselected graph remains independently native even while the selected
	// graph has a warm projection for this same genuine key.
	nativeRequest = attempt()
	nativeResult, err = native.VerifyAndConsume(ctx, nativeRequest)
	if err != nil {
		t.Fatal("unselected Reference graph changed after projection selection", err)
	}
	assertResult(nativeResult, nativeRequest, 1)
	before, after = after, observe()
	assertOneDebit(before, after, nativeResult)
	assertWarm()
	revokeKey, err := identity.NewIdempotencyKey([]byte("reference-valkey-native-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := native.Revoke(ctx, apikey.Revocation{
		Authentication: caller, IdempotencyKey: revokeKey, KeyID: record.ID, ExpectedVersion: record.Version, Network: "127.0.0.1",
	})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine native revocation did not commit", err)
	}
	// Revocation deliberately uses the unselected graph: no invalidation is
	// delivered, and this exact positive must still exist before verification.
	assertWarm()
	before = observe()
	if before.balance != after.balance || !before.observedAt.Equal(after.observedAt) || before.effects != after.effects+1 || before.sessions != after.sessions || before.issuances != after.issuances {
		t.Fatal("native revocation unexpectedly changed quota or session state")
	}
	deniedRequest := attempt()
	denied, selectedErr := selected.VerifyAndConsume(ctx, deniedRequest)
	var selectedUnknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(selectedErr, &selectedUnknown) || selectedUnknown.AttemptID != deniedRequest.AttemptID || denied.Validate() != nil || denied.AttemptID != deniedRequest.AttemptID || denied.Result != nil || denied.Quota != nil || denied.State != apikey.VerificationAttemptPossibleDebit || denied.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("warm Reference projection changed revoked-key native uncertainty or disclosed a principal", selectedErr)
	}
	assertWarm()
	after = observe()
	if after != before {
		t.Fatal("revoked warm-key attempt changed persisted quota, effects or sessions")
	}
	// The native finite profile cannot disclose the status of an older same-ID
	// attempt under revoked authority (ErrDebitOutcomeUnknown's public contract).
	// Retry that exact ID natively, not a new verification or guessed nondebit.
	nativeDenied, nativeErr := native.VerifyAndConsume(ctx, deniedRequest)
	var nativeUnknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(nativeErr, &nativeUnknown) || nativeUnknown.AttemptID != deniedRequest.AttemptID || nativeDenied.Validate() != nil || nativeDenied != denied {
		t.Fatal("selected revoked-key result diverged from its exact native source retry", nativeErr)
	}
	assertWarm()
	after = observe()
	if after != before {
		t.Fatal("exact native revoked-key retry changed persisted quota, effects or sessions")
	}
	if err := selectedStores.Close(ctx); err != nil {
		t.Fatal("selected Reference graph close failed", err)
	}
	if _, err := selected.VerifyAndConsume(ctx, attempt()); !errors.As(err, &unavailable) || observe() != after {
		t.Fatal("closed selected graph used retained transport or native fallback", err)
	}
}

func configureReferenceAPIKeyValkeyQuota(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	native := *c.APIKey
	spec := native.Configuration.Spec()
	spec.Quota = apikey.QuotaTokenBucket
	spec.TokenBucket = apikey.TokenBucketPolicy{Capacity: 6, RefillAmount: 1, RefillInterval: time.Hour}
	configuration, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	native.Configuration = configuration
	c.APIKey = &native
}

func selectReferenceAPIKeyValkeyProjection(t *testing.T, c *reference.StoreConfiguration, f liveStores, user identity.UserID) referenceAPIKeyValkeyProjectionObserver {
	observe, _ := selectReferenceAPIKeyValkeyProjectionControl(t, c, f, user)
	return observe
}

// The eviction witness shares exact-address selection and authenticated TLS
// plumbing with read-only observers. DEL is confined to that frozen owned key.
func selectReferenceAPIKeyValkeyProjectionControl(t *testing.T, c *reference.StoreConfiguration, f liveStores, user identity.UserID) (referenceAPIKeyValkeyProjectionObserver, func(context.Context, apikey.VerificationResult) error) {
	t.Helper()
	observe, evict, _ := selectReferenceAPIKeyValkeyProjectionAddress(t, c, f, user)
	return observe, evict
}

// selectReferenceAPIKeyValkeyProjectionAddress also returns the frozen exact
// projection address once an observation derived it. The row deletes every
// key it adds to the shared fixture on cleanup.
func selectReferenceAPIKeyValkeyProjectionAddress(t *testing.T, c *reference.StoreConfiguration, f liveStores, user identity.UserID) (referenceAPIKeyValkeyProjectionObserver, func(context.Context, apikey.VerificationResult) error, func() string) {
	t.Helper()
	cleanReferenceOwnedValkey(t, referenceOwnedValkeyKeys(t, t.Context()))
	read := func(path string, maximum int64) []byte {
		t.Helper()
		file, err := os.Open(path)
		if err != nil {
			t.Fatal("explicit owned API-key TLS fixture input required")
		}
		defer file.Close()
		value, err := io.ReadAll(io.LimitReader(file, maximum+1))
		if err != nil || len(value) == 0 || int64(len(value)) > maximum {
			t.Fatal("invalid bounded API-key TLS fixture input")
		}
		return value
	}
	endpoint, err := url.Parse(os.Getenv("APIKEY_VALKEY_ENDPOINT"))
	if err != nil || endpoint.Scheme != "rediss" || (endpoint.Hostname() != "127.0.0.1" && endpoint.Hostname() != "localhost") || endpoint.User != nil || endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		t.Fatal("explicit owned loopback API-key TLS endpoint required")
	}
	trust := read(os.Getenv("APIKEY_VALKEY_CA_FILE"), 65536)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		t.Fatal("owned API-key TLS trust invalid")
	}
	password := read(os.Getenv("APIKEY_VALKEY_PASSWORD_FILE"), 4096)
	t.Cleanup(func() { clear(password) })
	passwordSecret, err := apikeyvalkey.NewSecret(password)
	if err != nil {
		t.Fatal("owned API-key TLS authentication invalid")
	}
	namespaceKey := make([]byte, 32)
	if _, err := rand.Read(namespaceKey); err != nil {
		t.Fatal("projection namespace entropy unavailable")
	}
	t.Cleanup(func() { clear(namespaceKey) })
	namespaceSecret, err := apikeyvalkey.NewSecret(namespaceKey)
	if err != nil {
		t.Fatal(err)
	}
	namespace := "reference-apikey-" + string(commandIDForReference(t))
	selected := *c.APIKey
	selected.Valkey = &reference.APIKeyValkeyConfiguration{
		PermissionReduction: apikeypg.PermissionReductionStoreConfig{TenantID: otpTenant, UserID: user, ActorID: "reference-apikey-maintainer", ActorPolicyNamespace: "reference-apikey-maintenance"},
		Namespace:           namespace, DeploymentEpoch: 1, KeyReference: selected.ActiveEnvelopeKeyID,
		Valkey: apikeyvalkey.Config{
			Profile: "positive-projection", Topology: "standalone", Endpoint: endpoint.String(), Username: "default",
			Password: passwordSecret, NamespaceKey: namespaceSecret, TrustPEM: trust,
			MaximumDuration: selected.MaximumDuration, CacheTimeout: 100 * time.Millisecond,
			MaximumConcurrent: 4, MaximumPayloadBytes: 65536,
		},
	}
	c.APIKey = &selected
	selection := c.Session.Native.Execution.Profile
	var exactKey string
	var exactRecord apikey.KeyID
	operate := func(ctx context.Context, result apikey.VerificationResult, operation string) (time.Time, error) {
		if result.Owner.Spec().Kind != apikey.OwnerUser || result.Owner.Spec().UserID != user || result.Owner.Spec().TenantID != otpTenant || result.Record.ConfigurationID != selected.Configuration.Spec().ID {
			return time.Time{}, apikey.ErrInvalid
		}
		bounded, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if exactKey == "" {
			lookup := apikey.PositiveProjectionLookup{
				TenantID: otpTenant, ConfigurationID: result.Record.ConfigurationID, ConfigurationRevision: result.Record.ConfigurationRevision,
				KeyID: result.Record.ID, KeyAuthorityVersion: result.Record.AuthorityVersion,
				OwnerID: user, OwnerVersion: result.Owner.Version(), ConfigurationAuthorityVersion: result.ConfigurationAuthority.Version,
				PolicyVersion: result.PolicyVersion,
			}
			// Freeze only this exact projection address before any revocation.
			// Later observations must find the original physical entry, not look
			// up a newer epoch that could conceal a missed invalidation check.
			err := f.pool.Raw().QueryRow(bounded, `SELECT g.version::bigint,t.version::bigint,u.version::bigint,a.version::bigint
 FROM identity.global_authorities g CROSS JOIN identity.tenant_authorities t
 JOIN identity.users u ON u.tenant_id=t.tenant_id
 JOIN authorization_subject_authorities a ON a.tenant_id=u.tenant_id AND a.subject_id=u.user_id
 WHERE g.authority_id=$1 AND t.tenant_id=$2 AND u.user_id=$3 AND a.policy_namespace=$4`,
				selection.GlobalAuthorityID, otpTenant, string(user), selection.PolicyNamespace).Scan(&lookup.GlobalVersion, &lookup.TenantVersion, &lookup.UserVersion, &lookup.AuthorizationVersion)
			if err != nil {
				return time.Time{}, identity.UnavailableError{}
			}
			type lookupWire apikey.PositiveProjectionLookup
			wire, err := json.Marshal(struct {
				Namespace string
				Epoch     uint64
				Lookup    lookupWire
			}{namespace, 1, lookupWire(lookup)})
			if err != nil {
				return time.Time{}, apikey.ErrInvalid
			}
			mac := hmac.New(sha256.New, namespaceKey)
			_, _ = mac.Write(wire)
			exactKey = "identity:apikey:p:v1:" + hex.EncodeToString(mac.Sum(nil))
			exactRecord = result.Record.ID
		}
		if result.Record.ID != exactRecord {
			return time.Time{}, apikey.ErrInvalid
		}
		connection, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: endpoint.Hostname()}}).DialContext(bounded, "tcp", endpoint.Host)
		if err != nil {
			return time.Time{}, identity.UnavailableError{}
		}
		defer connection.Close()
		deadline, _ := bounded.Deadline()
		if connection.SetDeadline(deadline) != nil {
			return time.Time{}, identity.UnavailableError{}
		}
		reader := bufio.NewReaderSize(connection, 4096)
		command := func(arguments ...[]byte) ([]byte, error) {
			if _, err := fmt.Fprintf(connection, "*%d\r\n", len(arguments)); err != nil {
				return nil, identity.UnavailableError{}
			}
			for _, argument := range arguments {
				if _, err := fmt.Fprintf(connection, "$%d\r\n", len(argument)); err != nil {
					return nil, identity.UnavailableError{}
				}
				if _, err := connection.Write(argument); err != nil {
					return nil, identity.UnavailableError{}
				}
				if _, err := connection.Write([]byte("\r\n")); err != nil {
					return nil, identity.UnavailableError{}
				}
			}
			line, err := reader.ReadSlice('\n')
			if err != nil || len(line) > 32 || len(line) < 3 || line[len(line)-2] != '\r' {
				return nil, identity.UnavailableError{}
			}
			return line[:len(line)-2], nil
		}
		if reply, err := command([]byte("AUTH"), []byte("default"), password); err != nil || string(reply) != "+OK" {
			return time.Time{}, identity.UnavailableError{}
		}
		reply, err := command([]byte(operation), []byte(exactKey))
		if err != nil || len(reply) < 2 || reply[0] != ':' {
			return time.Time{}, identity.UnavailableError{}
		}
		expires, err := strconv.ParseInt(string(reply[1:]), 10, 64)
		if operation == "DEL" {
			if err != nil || expires != 1 {
				return time.Time{}, identity.UnavailableError{}
			}
			return time.Time{}, nil
		}
		if err != nil || expires == -1 {
			return time.Time{}, identity.UnavailableError{}
		}
		if expires == -2 {
			return time.Time{}, nil
		}
		if expires <= 0 {
			return time.Time{}, identity.UnavailableError{}
		}
		return time.UnixMilli(expires).UTC(), nil
	}
	observe := func(ctx context.Context, result apikey.VerificationResult) (time.Time, error) {
		return operate(ctx, result, "PEXPIRETIME")
	}
	evict := func(ctx context.Context, result apikey.VerificationResult) error {
		_, err := operate(ctx, result, "DEL")
		return err
	}
	return observe, evict, func() string { return exactKey }
}
