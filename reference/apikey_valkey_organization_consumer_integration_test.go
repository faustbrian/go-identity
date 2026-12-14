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
	"net/http"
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
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresOrganizationAPIKeyValkeyProjection(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organizationKey: true, organizationAPIKeyValkeyProjection: true, postgresBaseline: true})
}

// Registration, sessions, organization ownership, issuance and revocation all
// use the existing public owners. Only deployment selection and an exact-key
// read-only TLS observation belong to this witness.
func proveReferenceOrganizationAPIKeyValkeyConsumer(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, baseline reference.FeatureSet, workers reference.WorkerSet, workerConfigs []deliverypg.WorkerConfig, _ reference.ReferenceConfig, client *http.Client, base, origin string, messages <-chan string, user identity.UserID) {
	t.Helper()
	recipient := registerReferenceOrganizationHuman(t, ctx, client, base, origin, baseline, workers, messages)
	configureReferenceAPIKeyValkeyQuota(t, &c)
	nativeConfig := *c.APIKey
	if !nativeConfig.OrganizationOwned || nativeConfig.Valkey != nil || nativeConfig.OrganizationValkey != nil || nativeConfig.LegacyConfiguration != (apikey.Configuration{}) {
		t.Fatal("explicit native modern organization profile required")
	}
	spec := nativeConfig.Configuration.Spec()
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "organization/postgres", "identity/apikey/postgres"})
	request.CommandID = "migration_organization_apikey_valkey_consumer_0001"
	request.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-organization-api-key-valkey-consumer"))
	if out, err := nativeStores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("Reference native organization API-key migration", err)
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
		t.Fatal("explicit native organization quota prerequisite", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal("unselected native organization graph initialization", err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := nativeFeatures.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	creator := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, origin, user)
	manager := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, origin, recipient.user, "organization-recipient@example.invalid")
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	orgAuth := func(caller apikey.Authentication) organization.Authentication {
		return organization.Authentication{TenantID: caller.TenantID, Bearer: caller.Bearer}
	}
	created, err := orgs.Create(ctx, organization.CreateOperationRequest{Authentication: orgAuth(creator), IdempotencyKey: key("reference-valkey-org-create"), Name: "Reference projection owner", Slug: "reference-valkey-owner", CorrelationID: "reference-valkey-org-create"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine Reference organization creation", err)
	}
	orgID := created.OrganizationID
	added, err := orgs.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: orgAuth(creator), IdempotencyKey: key("reference-valkey-org-second-owner"), OrganizationID: orgID, UserID: recipient.user, Role: organization.RoleOwner, OrganizationVersion: 1, CorrelationID: "reference-valkey-org-second-owner"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine Reference second-owner admission", err)
	}
	issued, err := native.CreateOrganization(ctx, apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: creator, IdempotencyKey: key("reference-valkey-org-key"), Name: "Reference organization projection", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"}, OrganizationID: apikey.OrganizationID(orgID)})
	if err != nil {
		t.Fatal("genuine Reference organization issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().Kind != apikey.OwnerOrganization || record.Owner.Spec().OrganizationID != apikey.OrganizationID(orgID) || record.Owner.Spec().UserID != "" || record.Status != apikey.KeyActive {
		t.Fatal("organization issuance borrowed a human owner")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original organization key reveal unavailable")
	}
	secret, err := apikey.ParseSecret(wire)
	wire = ""
	if err != nil {
		t.Fatal("original modern organization credential malformed")
	}
	removed, err := orgs.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: orgAuth(manager), OrganizationID: orgID, UserID: user, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "reference-valkey-org-remove-creator"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine Reference creator removal", err)
	}
	attempt := func() apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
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
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1)
 FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, otpTenant, spec.ID, string(record.ID)).Scan(&out.balance, &out.observedAt, &out.effects, &out.sessions, &out.issuances)
		if err != nil {
			t.Fatal("native organization quota and effect observation", err)
		}
		return out
	}
	assertResult := func(out apikey.AtomicVerificationResult, request apikey.AtomicVerificationRequest, remaining uint64) {
		t.Helper()
		if out.Validate() != nil || out.AttemptID != request.AttemptID || out.State != apikey.VerificationAttemptDebited || out.Outcome != identity.CommitOutcomeCommitted || out.Result == nil || out.Quota == nil || out.Quota.Remaining != remaining {
			t.Fatal("organization projection lost one native debit")
		}
		if out.Result.ValidateAt(nativeConfig.Configuration, time.Now()) != nil || out.Result.Record.ID != record.ID || out.Result.Owner != record.Owner || out.Result.Owner.Spec().UserID != "" || out.Original.UserID != "" || len(out.Result.Grant) != 1 || out.Result.Grant[0] != "invoice.read" {
			t.Fatal("organization projection acquired a human or changed native authority")
		}
		var effects int64
		err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND command_id=$2 AND key_id=$3 AND fingerprint=$4`, otpTenant, string(request.AttemptID), string(record.ID), out.Fingerprint[:]).Scan(&effects)
		if err != nil || effects != 1 {
			t.Fatal("organization verification lacks one exact native attempt effect", err)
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
			t.Fatal("organization call changed other than one continuously refilled native debit")
		}
	}
	nativeRequest := attempt()
	nativeResult, err := native.VerifyAndConsume(ctx, nativeRequest)
	if err != nil {
		t.Fatal("removed creator invalidated independent organization credential", err)
	}
	assertResult(nativeResult, nativeRequest, 5)
	before := observe()
	if before.balance != 5*tokenUnits || before.sessions == 0 || before.issuances == 0 {
		t.Fatal("genuine organization sessions and finite native quota required")
	}
	selectedConfig := c
	observeProjection := selectReferenceOrganizationAPIKeyValkeyProjection(t, &selectedConfig, f, apikey.OrganizationID(orgID))
	for _, variant := range []string{"missing-organization", "mixed-user-selection"} {
		invalidConfig := selectedConfig
		invalidNative := *selectedConfig.APIKey
		if variant == "missing-organization" {
			invalidNative.OrganizationOwned = false
		} else {
			invalidNative.Valkey = &reference.APIKeyValkeyConfiguration{}
		}
		invalidConfig.APIKey = &invalidNative
		if stores, err := reference.ComposeStores(invalidConfig, deps); err == nil {
			_ = stores.Close(ctx)
			t.Fatal("organization projection accepted incompatible owner selection", variant)
		}
	}
	failedConfig := selectedConfig
	failedNative := *selectedConfig.APIKey
	failedProjection := *failedNative.OrganizationValkey
	failedProjection.Valkey.Endpoint = "rediss://127.0.0.1:1"
	failedNative.OrganizationValkey = &failedProjection
	failedConfig.APIKey = &failedNative
	_, failedFeatures := composeReferenceAPIKeyGraph(t, failedConfig, deps, workerConfigs)
	failed, err := failedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := failedFeatures.Initialize(ctx); err == nil {
		t.Fatal("selected missing organization TLS transport became ready")
	}
	var unavailable identity.UnavailableError
	if _, err := failed.VerifyAndConsume(ctx, attempt()); !errors.As(err, &unavailable) || observe() != before {
		t.Fatal("failed organization initialization used native or USER fallback", err)
	}
	selectedStores, selectedFeatures := composeReferenceAPIKeyGraph(t, selectedConfig, deps, workerConfigs)
	selected, err := selectedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selected.VerifyAndConsume(ctx, attempt()); !errors.As(err, &unavailable) || observe() != before {
		t.Fatal("uninitialized organization projection used native fallback", err)
	}
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal("selected Reference organization TLS graph initialization", err)
	}
	if expiry, err := observeProjection(ctx, *nativeResult.Result); err != nil || !expiry.IsZero() {
		t.Fatal("unselected native organization verification published a projection", err)
	}
	coldRequest := attempt()
	cold, err := selected.VerifyAndConsume(ctx, coldRequest)
	if err != nil {
		t.Fatal("selected Reference cold organization projection", err)
	}
	assertResult(cold, coldRequest, 4)
	after := observe()
	assertOneDebit(before, after, cold)
	projectionExpiry, err := observeProjection(ctx, *cold.Result)
	if err != nil || projectionExpiry.IsZero() || projectionExpiry.After(cold.Result.ValidUntil) || !time.Now().Before(projectionExpiry) {
		t.Fatal("real TLS Valkey lacks the exact still-valid organization projection", err)
	}
	assertWarm := func() {
		t.Helper()
		expiry, err := observeProjection(ctx, *cold.Result)
		if err != nil || !expiry.Equal(projectionExpiry) || !time.Now().Before(expiry) {
			t.Fatal("exact organization projection disappeared or renewed its deadline", err)
		}
	}
	var lastRequest apikey.AtomicVerificationRequest
	var last apikey.AtomicVerificationResult
	for _, remaining := range []uint64{3, 2} {
		assertWarm()
		lastRequest = attempt()
		last, err = selected.VerifyAndConsume(ctx, lastRequest)
		if err != nil {
			t.Fatal("selected Reference warm NEW organization attempt", err)
		}
		assertResult(last, lastRequest, remaining)
		if last.Fingerprint == cold.Fingerprint || last.Result.ValidUntil.After(cold.Result.ValidUntil) {
			t.Fatal("warm organization attempt reused cold quota custody or renewed authority")
		}
		before, after = after, observe()
		assertOneDebit(before, after, last)
		assertWarm()
	}
	replayed, err := selected.VerifyAndConsume(ctx, lastRequest)
	if err != nil {
		t.Fatal("selected exact original organization retry", err)
	}
	assertResult(replayed, lastRequest, 2)
	if replayed.Fingerprint != last.Fingerprint || replayed.Original != last.Original || *replayed.Quota != *last.Quota || replayed.Result.ValidUntil.After(last.Result.ValidUntil) || observe() != after {
		t.Fatal("organization retry spent quota, changed custody or renewed authority")
	}
	assertWarm()
	nativeRequest = attempt()
	nativeResult, err = native.VerifyAndConsume(ctx, nativeRequest)
	if err != nil {
		t.Fatal("unselected organization graph changed after projection selection", err)
	}
	assertResult(nativeResult, nativeRequest, 1)
	before, after = after, observe()
	assertOneDebit(before, after, nativeResult)
	assertWarm()
	if revoked, err := native.Revoke(ctx, apikey.Revocation{Authentication: manager, IdempotencyKey: key("reference-valkey-org-native-revoke"), KeyID: record.ID, ExpectedVersion: record.Version, Network: "127.0.0.1"}); err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual remaining owner could not revoke the organization key", err)
	}
	// The unselected owner sends no cache invalidation; the physical positive
	// must remain warm while the selected graph rejects the revoked credential.
	assertWarm()
	before = observe()
	if before.balance != after.balance || !before.observedAt.Equal(after.observedAt) || before.effects != after.effects+1 || before.sessions != after.sessions || before.issuances != after.issuances {
		t.Fatal("native organization revocation changed quota or sessions")
	}
	deniedRequest := attempt()
	denied, selectedErr := selected.VerifyAndConsume(ctx, deniedRequest)
	var unknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(selectedErr, &unknown) || unknown.AttemptID != deniedRequest.AttemptID || denied.Validate() != nil || denied.Result != nil || denied.Quota != nil || denied.State != apikey.VerificationAttemptPossibleDebit || denied.Outcome != identity.CommitOutcomeUnknown || observe() != before {
		t.Fatal("warm organization projection changed native revoked-key denial or debit custody", selectedErr)
	}
	assertWarm()
	nativeDenied, nativeErr := native.VerifyAndConsume(ctx, deniedRequest)
	if !errors.As(nativeErr, &unknown) || nativeDenied != denied || observe() != before {
		t.Fatal("selected revoked organization result differs from its exact native retry", nativeErr)
	}
	assertWarm()
	if err := selectedStores.Close(ctx); err != nil {
		t.Fatal("selected organization transport drain", err)
	}
	if _, err := selected.VerifyAndConsume(ctx, attempt()); !errors.As(err, &unavailable) || observe() != before {
		t.Fatal("closed organization graph retained transport or native fallback", err)
	}
}

func selectReferenceOrganizationAPIKeyValkeyProjection(t *testing.T, c *reference.StoreConfiguration, f liveStores, organizationID apikey.OrganizationID) referenceAPIKeyValkeyProjectionObserver {
	t.Helper()
	read := func(path string, maximum int64) []byte {
		t.Helper()
		file, err := os.Open(path)
		if err != nil {
			t.Fatal("explicit owned organization API-key TLS input required")
		}
		defer file.Close()
		value, err := io.ReadAll(io.LimitReader(file, maximum+1))
		if err != nil || len(value) == 0 || int64(len(value)) > maximum {
			t.Fatal("invalid bounded organization API-key TLS input")
		}
		return value
	}
	endpoint, err := url.Parse(os.Getenv("APIKEY_VALKEY_ENDPOINT"))
	if err != nil || endpoint.Scheme != "rediss" || endpoint.Hostname() != "127.0.0.1" || endpoint.User != nil || endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		t.Fatal("explicit owned loopback organization TLS endpoint required")
	}
	trust := read(os.Getenv("APIKEY_VALKEY_CA_FILE"), 65536)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		t.Fatal("owned organization TLS trust invalid")
	}
	password := read(os.Getenv("APIKEY_VALKEY_PASSWORD_FILE"), 4096)
	t.Cleanup(func() { clear(password) })
	credential, err := apikeyvalkey.NewSecret(password)
	if err != nil {
		t.Fatal("owned organization TLS authentication invalid")
	}
	namespaceKey := make([]byte, 32)
	if _, err := rand.Read(namespaceKey); err != nil {
		t.Fatal("organization namespace entropy unavailable")
	}
	t.Cleanup(func() { clear(namespaceKey) })
	namespaceSecret, err := apikeyvalkey.NewSecret(namespaceKey)
	if err != nil {
		t.Fatal(err)
	}
	namespace := "reference-org-apikey-" + string(commandIDForReference(t))
	selected := *c.APIKey
	selected.OrganizationValkey = &reference.APIKeyOrganizationValkeyConfiguration{
		PermissionReduction: apikeypg.OrganizationPermissionReductionStoreConfig{TenantID: otpTenant, OrganizationID: organizationID, ActorID: "reference-org-apikey-maintainer", ActorPolicyNamespace: "reference-org-apikey-maintenance"},
		Namespace:           namespace, DeploymentEpoch: 1, KeyReference: selected.ActiveEnvelopeKeyID,
		Valkey: apikeyvalkey.Config{Profile: "positive-projection", Topology: "standalone", Endpoint: endpoint.String(), Username: "default", Password: credential, NamespaceKey: namespaceSecret, TrustPEM: trust, MaximumDuration: selected.MaximumDuration, CacheTimeout: 100 * time.Millisecond, MaximumConcurrent: 4, MaximumPayloadBytes: 65536},
	}
	c.APIKey = &selected
	globalAuthorityID := c.Session.Native.Execution.Profile.GlobalAuthorityID
	var exactKey string
	var exactRecord apikey.KeyID
	return func(ctx context.Context, result apikey.VerificationResult) (time.Time, error) {
		owner := result.Owner.Spec()
		if owner.Kind != apikey.OwnerOrganization || owner.OrganizationID != organizationID || owner.UserID != "" || owner.TenantID != otpTenant || result.Record.ConfigurationID != selected.Configuration.Spec().ID {
			return time.Time{}, apikey.ErrInvalid
		}
		bounded, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if exactKey == "" {
			lookup := apikey.OrganizationPositiveProjectionLookup{TenantID: otpTenant, ConfigurationID: result.Record.ConfigurationID, ConfigurationRevision: result.Record.ConfigurationRevision, KeyID: result.Record.ID, RootID: result.Record.RootID, KeyAuthorityVersion: result.Record.AuthorityVersion, RootVersion: result.Record.RootVersion, OwnerKind: owner.Kind, OrganizationID: organizationID, OrganizationCredentialVersion: result.Owner.Version(), ConfigurationAuthorityVersion: result.ConfigurationAuthority.Version, PolicyVersion: result.PolicyVersion, Issuer: result.Record.Issuer, Environment: result.Record.Environment, Audience: result.Record.Audience}
			// These exact primary metadata epochs identify only the already
			// authenticated physical entry; they never grant authority or debit.
			err := f.pool.Raw().QueryRow(bounded, `SELECT g.version::bigint,t.version::bigint,o.version::bigint
 FROM identity.global_authorities g CROSS JOIN identity.tenant_authorities t
 JOIN organization.organizations o ON o.tenant_id=t.tenant_id
 WHERE g.authority_id=$1 AND t.tenant_id=$2 AND o.organization_id=$3`, globalAuthorityID, otpTenant, string(organizationID)).Scan(&lookup.GlobalVersion, &lookup.TenantVersion, &lookup.OrganizationVersion)
			if err != nil {
				return time.Time{}, identity.UnavailableError{}
			}
			type lookupWire apikey.OrganizationPositiveProjectionLookup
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
			exactKey = "identity:apikey:organization:p:v1:" + hex.EncodeToString(mac.Sum(nil))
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
		reply, err := command([]byte("PEXPIRETIME"), []byte(exactKey))
		if err != nil || len(reply) < 2 || reply[0] != ':' {
			return time.Time{}, identity.UnavailableError{}
		}
		expires, err := strconv.ParseInt(string(reply[1:]), 10, 64)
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
}
