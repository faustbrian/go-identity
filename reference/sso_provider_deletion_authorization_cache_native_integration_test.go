//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	projectionvalkey "github.com/faustbrian/go-authorization/v4/valkey"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	ssopg "github.com/faustbrian/go-sso/postgres"
	native "github.com/valkey-io/valkey-go"
)

func TestReferencePostgresSSOProviderDeletionAuthorizationCacheNative(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true,
		ssoProviderDeletionHTTPS: true, ssoProviderDeletionOrganization: true,
		ssoProviderDeletionAuthorization: true, ssoProviderDeletionAuthorizationCache: true})
}

// Reuse the owned authenticated TLS server used by Reference session caching.
// The graph borrows this client; it remains alive through reconstruction.
func referenceAuthorizationCacheClient(t *testing.T, proof *referenceSessionCacheProof) native.Client {
	t.Helper()
	if proof == nil || !filepath.IsAbs(proof.fixture) {
		t.Fatal("authorization cache proof requires the genuine owned session-cache fixture")
	}
	read := func(name string, maximum int64) []byte {
		t.Helper()
		file, err := os.Open(filepath.Join(proof.fixture, name))
		if err != nil {
			t.Fatal("owned authorization cache fixture input unavailable")
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, maximum+1))
		if err != nil || len(data) == 0 || int64(len(data)) > maximum {
			t.Fatal("owned authorization cache fixture input invalid")
		}
		return data
	}
	port, err := strconv.Atoi(string(bytes.TrimSpace(read("port", 5))))
	if err != nil || port < 1 || port > 65535 {
		t.Fatal("owned loopback authorization cache port required")
	}
	password := read("password", 4096)
	defer clear(password)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read("server.crt", 65536)) {
		t.Fatal("owned authorization cache trust unavailable")
	}
	client, err := native.NewClient(native.ClientOption{InitAddress: []string{"127.0.0.1:" + strconv.Itoa(port)},
		Username: "default", Password: string(password), PipelineMultiplex: -1,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "127.0.0.1"}})
	if err != nil {
		t.Fatal("owned native authorization cache transport unavailable")
	}
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := client.Do(ctx, client.B().Ping().Build()).Error(); err != nil {
		t.Fatal("owned native authorization cache transport did not answer")
	}
	return client
}

func referenceAuthorizationCacheRoles() organization.DynamicRoleConfig {
	return organization.DynamicRoleConfig{Version: 1, MaximumRoles: 8, Catalog: []organization.Permission{
		{ID: "provider-only-view", Action: "provider.view", ResourceType: "project"},
		{ID: "local-view", Action: "local.view", ResourceType: "project"},
	}}
}

func proveReferenceAuthorizationCacheSelection(t *testing.T, c reference.StoreConfiguration, d reference.ReferenceDependencies,
	unselected reference.FeatureSet,
) {
	t.Helper()
	if handle, err := unselected.SSOProviderDeletionAuthorizationCache(); err == nil || handle != nil {
		t.Fatal("installed cache history enabled an unselected native cache application")
	}
	if c.Organization == nil || c.Organization.RoleProjection == nil || c.SSOProviderDeletionAuthorizationCache == nil {
		t.Fatal("cache selection proof requires the complete actual selected profile")
	}
	for _, missing := range []string{"primary-projection", "native-client", "original-authorization-owner", "exact-primary-scope"} {
		candidate, deps := c, d
		org := *c.Organization
		candidate.Organization = &org
		switch missing {
		case "primary-projection":
			org.RoleProjection = nil
		case "native-client":
			deps.OrganizationRoleProjectionClient = nil
		case "original-authorization-owner":
			candidate.SSOProviderDeletionAuthorization = nil
		case "exact-primary-scope":
			projection := *org.RoleProjection
			projection.OrganizationID = "different-primary-organization"
			org.RoleProjection = &projection
		}
		if graph, err := reference.ComposeStores(candidate, deps); err == nil {
			cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(cleanup)
			cancel()
			t.Fatal("cache acknowledgement accepted missing or mismatched native authority", missing)
		}
	}
}

// Extend only the already-established historical grant target. Membership and
// operator sessions still come from the genuine public registration fixture.
func prepareReferenceAuthorizationCacheRoles(t *testing.T, ctx context.Context, f liveStores,
	org organization.ID, provider string, target identity.UserID,
) {
	t.Helper()
	statements := func(permission string) []byte {
		wire, err := json.Marshal([]organization.RoleStatement{{PermissionID: permission, ResourceID: "one", Effect: authorization.Allow}})
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 VALUES($1,$2,'deletion-provider-only','Provider only',1,'active',$3)`, otpTenant, org, statements("provider-only-view")); err != nil {
		t.Fatal("establish exact selected provider-only historical role", err)
	}
	if result, err := f.pool.Raw().Exec(ctx, `UPDATE organization.custom_roles SET statements=$3
 WHERE tenant_id=$1 AND organization_id=$2 AND role_id='deletion-history-reader'`, otpTenant, org, statements("local-view")); err != nil || result.RowsAffected() != 1 {
		t.Fatal("establish independent local permission", err)
	}
	if result, err := f.pool.Raw().Exec(ctx, `UPDATE organization.provider_role_grants SET role_ids=ARRAY['deletion-provider-only']
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND user_id=$4`, otpTenant, org, provider, target); err != nil || result.RowsAffected() != 1 {
		t.Fatal("isolate provider-only permission from the preserved independent grant", err)
	}
}

type referenceAuthorizationCacheWarmView struct {
	projection *projectionvalkey.ScopedEpochProjection
	entry      [32]byte
	epoch      uint64
	wire       []byte
}

// Observe the exact public native transport selected by Reference. No fixture
// store, fabricated role payload or application authorization owner is used.
func warmReferenceAuthorizationCacheView(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, client native.Client, selection reference.OrganizationRoleProjectionConfiguration,
	actor organization.Authentication, user identity.UserID,
) referenceAuthorizationCacheWarmView {
	t.Helper()
	checkReferenceAuthorizationCachePermission(t, ctx, features, selection.OrganizationID, actor, "provider.view", authorization.Allow)
	checkReferenceAuthorizationCachePermission(t, ctx, features, selection.OrganizationID, actor, "local.view", authorization.Allow)
	var epoch, memberVersion, authorizationVersion uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.version,m.version,m.authorization_version
 FROM organization.organizations o JOIN organization.memberships m USING(tenant_id,organization_id)
 WHERE o.tenant_id=$1 AND o.organization_id=$2 AND m.user_id=$3`, selection.TenantID, selection.OrganizationID, user).
		Scan(&epoch, &memberVersion, &authorizationVersion); err != nil {
		t.Fatal("observe exact current primary role-cache profile", err)
	}
	frame, err := json.Marshal([]string{"reference.organization.role-projection.v1", selection.DeploymentID,
		string(selection.TenantID), string(selection.OrganizationID), "organization.effective-role.direct-provider.v1"})
	if err != nil {
		t.Fatal(err)
	}
	scope := sha256.Sum256(frame)
	projection, err := projectionvalkey.NewScopedEpochProjection(client, scope, selection.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := json.Marshal([]string{"organization.effective-role.direct-provider.v1", string(selection.TenantID),
		string(selection.OrganizationID), string(user), strconv.FormatUint(epoch, 10), strconv.FormatUint(memberVersion, 10),
		strconv.FormatUint(authorizationVersion, 10), "8"})
	if err != nil {
		t.Fatal(err)
	}
	entry := sha256.Sum256(profile)
	wire, hit, err := projection.Read(ctx, entry, epoch)
	if err != nil || !hit || len(wire) == 0 {
		t.Fatal("actual selected primary permission reads did not warm native Valkey projection", err)
	}
	prefix := "authorization:scoped-epoch:v1:{" + hex.EncodeToString(scope[:]) + "}"
	keys := []string{prefix + ":floor", prefix + ":entry:" + hex.EncodeToString(entry[:]) + ":" + strconv.FormatUint(epoch, 10)}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := client.Do(cleanup, client.B().Del().Key(keys...).Build()).Error(); err != nil {
			t.Error("cleanup exact task-owned authorization projection keys failed")
		}
		clear(wire)
	})
	return referenceAuthorizationCacheWarmView{projection: projection, entry: entry, epoch: epoch, wire: wire}
}

func checkReferenceAuthorizationCachePermission(t *testing.T, ctx context.Context, features reference.FeatureSet,
	org organization.ID, actor organization.Authentication, action authorization.Action, want authorization.Outcome,
) {
	t.Helper()
	owner, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	view, err := owner.Get(ctx, organization.ReadRequest{Authentication: actor, OrganizationID: org, CorrelationID: "cache-current-role-owner"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := owner.CheckPermission(ctx, organization.PermissionCheckRequest{Authentication: actor, OrganizationID: org,
		OrganizationVersion: view.Organization.Version, Action: action, ResourceType: "project", ResourceID: "one", CorrelationID: "cache-current-permission"})
	if err != nil || result.Outcome != want {
		t.Fatal("actual primary permission disagrees with provider retirement or preserved local authority", action, err)
	}
}

// Callbacks invoke the real Reference port over the original admitted scope;
// the shared HTTPS harness owns graph setup, selection and reconstruction.
func proveReferenceAuthorizationCacheAcknowledgement(t *testing.T, ctx context.Context,
	features reference.FeatureSet, org organization.ID, actor organization.Authentication,
	cascade organization.CascadeID, generation uint64, selected, unrelated referenceAuthorizationCacheWarmView,
	key identity.LifecycleAcknowledgementEvidenceKey,
	apply func() (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error),
	reconstruct func() (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error),
) ssopg.ProviderDeletionAuthorizationCacheApplicationResult {
	t.Helper()
	applied, err := apply()
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || !applied.Acknowledgement.Valid() {
		t.Fatal("selected native authorization cache consumer failed to apply", err)
	}
	wire, err := applied.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		t.Fatal("native cache acknowledgement did not verify with selected retained key", err)
	}
	record := verified.Record()
	if record.ConsumerID != "authorization/valkey" || record.CascadeID != identity.CascadeID(cascade) || record.Generation != generation ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion <= selected.epoch ||
		record.MutationVersion != record.CheckpointVersion {
		t.Fatal("cache acknowledgement lost exact primary epoch, consumer or admitted deletion scope")
	}
	if payload, hit, err := selected.projection.Read(ctx, selected.entry, selected.epoch); err != nil || hit || payload != nil {
		t.Fatal("confirmed cache acknowledgement left retired native provider-role view readable", err)
	}
	if written, err := selected.projection.Write(ctx, selected.entry, selected.epoch, selected.wire, time.Second); err != nil || written {
		t.Fatal("late old-epoch fill revived retired provider-role view", err)
	}
	if payload, hit, err := unrelated.projection.Read(ctx, unrelated.entry, unrelated.epoch); err != nil || !hit || !bytes.Equal(payload, unrelated.wire) {
		t.Fatal("exact cache invalidation discarded unrelated actual warm role projection", err)
	}
	for range 2 {
		replayed, err := reconstruct()
		replayedWire, wireErr := replayed.Acknowledgement.MarshalBinary()
		unchanged := err == nil && wireErr == nil && reflect.DeepEqual(replayed, applied) && bytes.Equal(replayedWire, wire)
		clear(replayedWire)
		if !unchanged {
			t.Fatal("reconstructed Reference graph replaced original native cache command or acknowledgement", err)
		}
	}
	checkReferenceAuthorizationCachePermission(t, ctx, features, org, actor, "provider.view", authorization.Deny)
	checkReferenceAuthorizationCachePermission(t, ctx, features, org, actor, "local.view", authorization.Allow)
	return applied
}

func referenceAuthorizationCachePreserved(t *testing.T, ctx context.Context, f liveStores) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM sso_providers.provider_deletion_cascades c),
 'siblings',(SELECT jsonb_agg(to_jsonb(u) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE consumer_id<>'authorization/valkey'),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'progress',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_retirements p),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,role_id) FROM organization.custom_roles r),
 'bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY tenant_id,organization_id,user_id,role_id) FROM organization.role_bindings b),
 'terminal',(SELECT count(*) FROM public.outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`).Scan(&state); err != nil {
		t.Fatal("observe original pending cascade, sibling proofs and primary role authority", err)
	}
	return state
}

func assertReferenceAuthorizationCacheOnlyApplied(t *testing.T, ctx context.Context, f liveStores,
	scope reference.SSOProviderDeletionAuthorizationScope, applied ssopg.ProviderDeletionAuthorizationCacheApplicationResult, preserved string,
) {
	t.Helper()
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(applied.Command.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCommand)
	wire, err := applied.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	var exact bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='applied' AND applied_command_id=$2 AND authorization_cache_acknowledgement=$3
  AND authorization_cache_ack_key_version=9 AND authorization_cache_epoch=$5::numeric
  AND octet_length(authorization_cache_projection_digest)=32
  AND authorization_cache_source_command_id=(SELECT applied_command_id FROM sso_providers.provider_deletion_consumers
   WHERE cascade_id=$1 AND generation=$4 AND consumer_id='authorization')
  FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=$4 AND consumer_id='authorization/valkey')
 AND (SELECT count(*)=9 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=$4)
 AND (SELECT count(*)=6 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL)
  FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=$4
  AND consumer_id NOT IN ('organization','authorization','authorization/valkey'))
 AND (SELECT state='pending' FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1 AND generation=$4)
 AND (SELECT count(*)=1 FROM audit.identity_command_bindings WHERE command_id=$2)
 AND (SELECT count(*)=1 FROM public.identity_outbox_bindings WHERE command_id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.outbox_messages WHERE topic='enterprise_provider.deleted.v1')`,
		rawCascade, rawCommand, wire, scope.Generation, strconv.FormatUint(applied.Acknowledgement.Record().CheckpointVersion, 10)).Scan(&exact); err != nil || !exact {
		t.Fatal("cache application did not retain exactly one original proof while six siblings and aggregate remain pending", err)
	}
	if referenceAuthorizationCachePreserved(t, ctx, f) != preserved {
		t.Fatal("cache application changed original owner proofs, pending cascade or primary role history")
	}
}
