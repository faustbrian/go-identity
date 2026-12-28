//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresOrganizationDeletionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, postgresBaseline: true})
}

// The passkey password history replaces the lifecycle predicate; deletion
// extends that replacement instead of the lifecycle step. This graph proves
// the composed histories migrate and boot; the harness runs the HTTPS
// deletion journey only on the email-signin graph, and password/postgres
// consumes a real delete-action proof over the passkey history.
// With the OAuth server composed, the reconciler runs the oauth-server and
// oauth-server/oidc consumers itself: neither is a stand-in, and the deletion
// moves from pending to deleted through their real acknowledgements.
func TestReferencePostgresOrganizationDeletionOAuthServerHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, postgresBaseline: true, oauthPublicOIDC: true})
}

// With SCIM composed, the reconciler observes the deleted organization's SCIM
// connections: a connection left undeleted keeps scim pending, and
// scim/organization, holding no managed connection, settles not applicable.
// The privacy administrator then waives scim's unsupported external delete,
// and the deletion closes as completed locally with an external limitation.
func TestReferencePostgresOrganizationDeletionWithSCIMHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, organizationDeletionSCIM: true, postgresBaseline: true})
}

// With enterprise OIDC sign-in composed, the reconciler runs the sso
// consumer itself: it erases the organization's enterprise credential and
// token custody, acknowledges, and the deletion moves from pending to
// deleted.
func TestReferencePostgresOrganizationDeletionWithEnterpriseSSOHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, enterpriseOIDC: true, postgresBaseline: true})
}

func TestReferencePostgresOrganizationDeletionWithPasskeyPasswordHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, passkey: true, postgresBaseline: true})
}

// With user-owned API keys only, no key can belong to the organization: the
// API-key consumer settles not applicable and the deletion closes.
func TestReferencePostgresOrganizationDeletionWithUserAPIKeysHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, apiKey: true, postgresBaseline: true})
}

// Organization-owned keys without archive revocation are revoked by the
// deletion's own revoker actor, and the deletion closes.
func TestReferencePostgresOrganizationDeletionWithOrganizationAPIKeysHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, apiKey: true, organizationDeletionOrganizationKeys: true, postgresBaseline: true})
}

// referenceDeletionPrivacyAdmin is the configured legal-hold administrator.
// Signup allocates it to the next registration once the proof arms it; it is
// never a member of the organization.
const referenceDeletionPrivacyAdmin = "AAAAAAAAAAAAAAAAAAAABA"

var referenceDeletionNextUser struct {
	sync.Mutex
	armed bool
}

type referenceLegalHoldPolicy struct{ revision uint64 }

func (p referenceLegalHoldPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if string(c.Request.Tenant) == otpTenant && string(c.Request.Subject.ID) == referenceDeletionPrivacyAdmin && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Action == authorization.Action(organization.Update) && (c.Request.Resource.Type == "organization.legal-hold" || c.Request.Resource.Type == organization.DeletionWaiverResource) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: authorization.Revision(p.revision)}, nil
}

// referenceDeletionReconciler is the deployment service account that closes
// admitted deletions. It is never a user and holds no membership.
const referenceDeletionReconciler = "reference-deletion-reconciler"

type referenceDeletionClosePolicy struct{ revision uint64 }

func (p referenceDeletionClosePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if string(c.Request.Tenant) == otpTenant && string(c.Request.Subject.ID) == referenceDeletionReconciler && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Action == organizationpg.DeletionCloseAction && c.Request.Resource.Type == "organization" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: authorization.Revision(p.revision)}, nil
}

func referenceDeletionProfile(c reference.StoreConfiguration) organization.DeletionPreparationConfig {
	// The manifest is exactly the consumers this graph composes.
	return organization.DeletionPreparationConfig{Version: 1, ProofAudience: "reference-organization-lifecycle", ConsumerManifestVersion: "reference-deletion-v1", Consumers: reference.OrganizationDeletionManifest(c)}
}

func referenceDeletionKey(seed byte) identity.LifecycleAcknowledgementEvidenceKey {
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{seed})
	if err != nil {
		panic(err)
	}
	return k
}

// referenceExternalConsumerKey is the stand-in external consumer's own
// evidence key, which no other consumer holds.
func referenceExternalConsumerKey(consumer string) identity.LifecycleAcknowledgementEvidenceKey {
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, sha256.Sum256([]byte("reference-external-consumer\x00"+consumer)))
	if err != nil {
		panic(err)
	}
	return k
}

// referenceExternalConsumerKeys gives each composed consumer the reconciler
// does not run its own key.
func referenceExternalConsumerKeys(c reference.StoreConfiguration) map[string][]identity.LifecycleAcknowledgementEvidenceKey {
	keys := map[string][]identity.LifecycleAcknowledgementEvidenceKey{}
	for _, consumer := range reference.OrganizationDeletionExternalConsumers(c) {
		keys[consumer] = []identity.LifecycleAcknowledgementEvidenceKey{referenceExternalConsumerKey(consumer)}
	}
	return keys
}

func configureReferenceOrganizationDeletion(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: string(organization.Delete), Audience: "reference-organization-lifecycle"})
	c.Organization.Deletion = &reference.OrganizationDeletionConfiguration{
		Primary:    passwordpg.ActionPrimaryConfig{Action: string(organization.Delete), Audience: "reference-organization-lifecycle", MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer},
		Profile:    referenceDeletionProfile(*c),
		CascadeKey: [32]byte{41},
		Hold:       organization.OrganizationHoldConfig{Profile: organization.OrganizationHoldProfile{Version: 1, TenantID: otpTenant, ActorID: referenceDeletionPrivacyAdmin, AuthorityID: "reference-legal-operator", PolicyVersion: c.Organization.Core.PolicyVersion}, Authorization: referenceLegalHoldPolicy{revision: c.Organization.Core.PolicyVersion}},
		Closure: reference.OrganizationDeletionClosureConfiguration{ActorID: referenceDeletionReconciler, Authorization: referenceDeletionClosePolicy{revision: c.Organization.Core.PolicyVersion}, EvidenceKey: referenceDeletionEvidenceKey,
			SessionEvidenceKey: referenceDeletionKey(44), SessionCacheEvidenceKey: referenceDeletionKey(45), APIKeyEvidenceKey: referenceDeletionKey(46), APIKeyCacheEvidenceKey: referenceDeletionKey(47), SessionBatchLimit: 50,
			AuthorizationEvidenceKey: referenceDeletionKey(48), AuthorizationBatchLimit: 50, AuthorizationCacheEvidenceKey: referenceDeletionKey(49),
			OAuthServerEvidenceKey: referenceDeletionKey(50), OIDCEvidenceKey: referenceDeletionKey(51), OAuthBatchLimit: 50,
			DeliveryEvidenceKey: referenceDeletionKey(52), DeliveryBatchLimit: 16, DeliveryAuditActorID: referenceDeletionReconciler, DeliveryAuditCorrelationID: "reference-organization-deletion",
			DeliveryAuditPolicyID: "reference-organization-deletion", DeliveryAuditPolicyVersion: 1,
			SCIMEvidenceKey: referenceDeletionKey(55), SCIMOrganizationEvidenceKey: referenceDeletionKey(56), SCIMBatchLimit: 50,
			AuditEvidenceKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: referenceDeletionAuditKey}, AuditEvidenceKeyVersion: 7, ImpersonationEvidenceKey: referenceDeletionKey(53),
			SSOEvidenceKey: referenceDeletionKey(58), SSOEvidenceKeyVersion: 1,
			ExternalConsumerKeys: referenceExternalConsumerKeys(*c)},
	}
	selectUser := c.PasswordSignup.Native.SelectUser
	c.PasswordSignup.Native.SelectUser = func(ctx context.Context) (identity.UserID, error) {
		referenceDeletionNextUser.Lock()
		armed := referenceDeletionNextUser.armed
		referenceDeletionNextUser.armed = false
		referenceDeletionNextUser.Unlock()
		if armed {
			return referenceDeletionPrivacyAdmin, ctx.Err()
		}
		return selectUser(ctx)
	}
	c.HTTPOrganization.DeletionPlan, c.HTTPOrganization.Delete = true, true
	if c.APIKey != nil && c.APIKey.OrganizationOwned && c.APIKey.OrganizationArchive == nil {
		c.Organization.Deletion.Closure.APIKeyRevoker = &reference.APIKeyOrganizationArchiveConfiguration{ActorID: archiveKeysActor, ActorPolicyNamespace: archiveKeysNamespace, RetentionPolicyVersion: 1, BatchSize: 1}
	}
}

// proveReferenceOrganizationDeletionEntryPointManifest composes the deletion
// graph through an entry point that adds the OAuth server, OAuth session
// access: the ComposeStores manifest leaves oauth-server out and is refused,
// and the manifest OrganizationDeletionManifestFor names for the entry
// point's documented value composes.
func proveReferenceOrganizationDeletionEntryPointManifest(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies, origin string) {
	t.Helper()
	if slices.Contains(reference.OrganizationDeletionManifest(c), organization.NewDeletionConsumerContract("oauth-server", 1)) {
		// The graph already selects the OAuth server itself.
		return
	}
	access := configureReferenceOAuthSessionAccess(t, c, origin)
	compose := func(manifest []organization.DeletionConsumerContract, external []string) error {
		candidate, org := c, *c.Organization
		deletion := *org.Deletion
		deletion.Profile.Consumers = manifest
		keys := map[string][]identity.LifecycleAcknowledgementEvidenceKey{}
		for _, consumer := range external {
			keys[consumer] = []identity.LifecycleAcknowledgementEvidenceKey{referenceExternalConsumerKey(consumer)}
		}
		deletion.Closure.ExternalConsumerKeys = keys
		org.Deletion = &deletion
		candidate.Organization = &org
		graph, err := reference.ComposeStoresWithOAuthSessionAccess(candidate, deps, access)
		if err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
		}
		return err
	}
	err := compose(reference.OrganizationDeletionManifest(c), reference.OrganizationDeletionExternalConsumers(c))
	if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_organization_deletion_consumers" {
		t.Fatal("the ComposeStores manifest was not refused for an entry point that adds the OAuth server", err)
	}
	manifest, err := reference.OrganizationDeletionManifestFor(c, reference.OrganizationDeletionOAuthServer)
	if err != nil {
		t.Fatal(err)
	}
	external, err := reference.OrganizationDeletionExternalConsumersFor(c, reference.OrganizationDeletionOAuthServer)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(manifest, organization.NewDeletionConsumerContract("oauth-server", 1)) {
		t.Fatal("the entry point's manifest does not add oauth-server")
	}
	if err := compose(manifest, external); err != nil {
		t.Fatal("the manifest named for the entry point did not compose", err)
	}
}

func proveReferenceOrganizationDeletionSelection(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	for _, mode := range []string{"no-lifecycle", "action", "audience", "cookie", "no-native", "cascade-key", "profile-audience", "profile-consumers", "profile-version", "closure-actor", "closure-authorization", "closure-key", "session-key", "session-limit", "delivery-key", "delivery-limit", "delivery-audit", "delivery-audit-token", "delivery-untracked", "scim-key", "scim-organization-key", "scim-limit", "consumers-omitted", "consumers-uncomposed", "api-key-revoker-unused"} {
		candidate, org := c, *c.Organization
		candidate.Organization = &org
		http := *c.HTTPOrganization
		candidate.HTTPOrganization = &http
		if org.Deletion != nil {
			selected := *org.Deletion
			org.Deletion = &selected
		}
		if strings.HasPrefix(mode, "scim-") && !slices.Contains(reference.OrganizationDeletionManifest(c), organization.NewDeletionConsumerContract("scim", 1)) {
			// The SCIM consumer settings are required only with SCIM composed.
			continue
		}
		switch mode {
		case "no-lifecycle":
			org.Lifecycle = nil
			http.Archive, http.Restore = false, false
		case "action":
			org.Deletion.Primary.Action = string(organization.Archive)
		case "audience":
			org.Deletion.Primary.Audience = "other-audience"
		case "cookie":
			org.Deletion.Primary.Transport = session.CredentialCookie
		case "no-native":
			org.Deletion = nil
		case "cascade-key":
			org.Deletion.CascadeKey = [32]byte{}
		case "profile-audience":
			org.Deletion.Profile.ProofAudience = "other-audience"
		case "profile-consumers":
			org.Deletion.Profile.Consumers = org.Deletion.Profile.Consumers[1:]
		case "profile-version":
			org.Deletion.Profile.Version = 2
		case "closure-actor":
			org.Deletion.Closure.ActorID = ""
		case "closure-authorization":
			org.Deletion.Closure.Authorization = nil
		case "closure-key":
			org.Deletion.Closure.EvidenceKey = identity.LifecycleAcknowledgementEvidenceKey{}
		case "session-key":
			org.Deletion.Closure.SessionEvidenceKey = identity.LifecycleAcknowledgementEvidenceKey{}
		case "session-limit":
			org.Deletion.Closure.SessionBatchLimit = 0
		case "delivery-key":
			org.Deletion.Closure.DeliveryEvidenceKey = identity.LifecycleAcknowledgementEvidenceKey{}
		case "delivery-limit":
			// The delivery consumer retires at most 16 payloads per pass.
			org.Deletion.Closure.DeliveryBatchLimit = 17
		case "delivery-audit":
			org.Deletion.Closure.DeliveryAuditPolicyVersion = 0
		case "delivery-audit-token":
			// The delivery consumer accepts only [A-Za-z0-9_-]{1,64}
			// attribution; anything else fails startup.
			org.Deletion.Closure.DeliveryAuditActorID = "svc:deletion"
		case "scim-key":
			org.Deletion.Closure.SCIMEvidenceKey = identity.LifecycleAcknowledgementEvidenceKey{}
		case "scim-organization-key":
			org.Deletion.Closure.SCIMOrganizationEvidenceKey = identity.LifecycleAcknowledgementEvidenceKey{}
		case "scim-limit":
			org.Deletion.Closure.SCIMBatchLimit = 1001
		case "delivery-untracked":
			// Retiring payloads with their audit transitions needs delivery
			// state tracking.
			selected := *candidate.Delivery
			selected.Enqueue.StateTracking = false
			candidate.Delivery = &selected
		case "consumers-omitted":
			// Leaving out an installed consumer, the session store, is refused.
			org.Deletion.Profile.Consumers = slices.DeleteFunc(slices.Clone(org.Deletion.Profile.Consumers), func(c organization.DeletionConsumerContract) bool { return c.ID == "identity/session" })
		case "api-key-revoker-unused":
			// A revoker without organization-owned keys lacking archive
			// revocation has nothing to revoke and is refused.
			org.Deletion.Closure.APIKeyRevoker = &reference.APIKeyOrganizationArchiveConfiguration{ActorID: "reference-deletion-api-key-revoker", ActorPolicyNamespace: "identity", BatchSize: 10}
			if candidate.APIKey != nil {
				keys := *candidate.APIKey
				keys.OrganizationOwned = false
				candidate.APIKey = &keys
				org.Deletion.Profile.Consumers = reference.OrganizationDeletionManifest(candidate)
			}
		case "consumers-uncomposed":
			// Naming a consumer this graph does not compose is refused.
			org.Deletion.Profile.Consumers = append(slices.Clone(org.Deletion.Profile.Consumers), organization.NewDeletionConsumerContract("identity/impersonation", 1))
		}
		if graph, err := reference.ComposeStores(candidate, deps); err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
			t.Fatal("invalid deletion dependency accepted", mode)
		}
	}
	// Organization-owned keys without archive revocation need the deletion's
	// own revoker actor: composing them without one is refused by name.
	if c.APIKey != nil {
		candidate, org := c, *c.Organization
		candidate.Organization = &org
		deletion := *org.Deletion
		org.Deletion = &deletion
		keys := *c.APIKey
		keys.OrganizationOwned, keys.OrganizationArchive = true, nil
		candidate.APIKey = &keys
		deletion.Profile.Consumers = reference.OrganizationDeletionManifest(candidate)
		deletion.Closure.APIKeyRevoker = nil
		var refused identity.InvalidInputError
		if graph, err := reference.ComposeStores(candidate, deps); !errors.As(err, &refused) || refused.Field != "reference_organization_deletion_api_key_revoker" {
			if err == nil {
				bounded, stop := context.WithTimeout(context.Background(), time.Second)
				_ = graph.Close(bounded)
				stop()
			}
			t.Fatal("organization keys without a deletion revoker were not refused", err)
		}
	}
}

// Every identity, session, action-proof, organization, legal-hold and
// protected transaction owner here is a real public API. The only direct SQL
// moves the archive time past the restoration window.
func proveReferenceOrganizationDeletion(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, workers reference.WorkerSet, workerConfigs []deliverypg.WorkerConfig, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if c.Organization.Deletion.Closure.APIKeyRevoker != nil {
		// Provision the revoker actor's authority scope, as a deployment would.
		if _, err := authority.InitializeAuthority(ctx, f.pool.Raw(), authority.AuthorityScope{TenantID: otpTenant, PolicyNamespace: archiveKeysNamespace, SubjectID: archiveKeysActor}, time.Second); err != nil {
			t.Fatal("revoker actor authority", err)
		}
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	referenceDeletionNextUser.Lock()
	referenceDeletionNextUser.armed = true
	referenceDeletionNextUser.Unlock()
	admin := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "privacy-admin")
	if admin.user != referenceDeletionPrivacyAdmin {
		t.Fatal("the privacy administrator was not allocated", admin.user)
	}
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	holds, err := features.OrganizationLegalHolds()
	if err != nil {
		t.Fatal(err)
	}
	key := func(value string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("deletion-create"), Name: "Deletion organization", Slug: "reference-deletion", CorrelationID: "deletion-setup"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real deletion setup", err)
	}
	org := created.OrganizationID
	var orgKey apikey.KeyID
	if c.Organization.Deletion.Closure.APIKeyRevoker != nil {
		orgKey = issueReferenceDeletionOrganizationKey(t, ctx, c, deps, workerConfigs, origin, owner, org)
	}
	call := func(h organizationTestHuman, path string, body any, requestKey string, device []*http.Cookie) (int, []byte, []*http.Cookie) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if h.auth.Bearer.Token() != "" {
			r.Header.Set("Authorization", "Bearer "+h.auth.Bearer.Token())
		}
		if requestKey != "" {
			r.Header.Set("Idempotency-Key", requestKey)
		}
		if path == "/v1/session/preauth-issue" {
			r.Header.Set("Origin", origin)
		}
		for _, cookie := range device {
			r.AddCookie(cookie)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(res.Body, 16385))
		if readErr != nil || res.Body.Close() != nil || len(out) > 16384 || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("deletion HTTP cleanup/custody")
		}
		return res.StatusCode, out, res.Cookies()
	}
	code, _, device := call(organizationTestHuman{}, "/v1/session/preauth-issue", map[string]string{"method": "password"}, "", nil)
	if code != 200 {
		t.Fatal("deletion device", code)
	}
	proof := func(op organization.Operation) string {
		t.Helper()
		code, wire, _ := call(owner, "/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": string(op), "audience": "reference-organization-lifecycle"}, "", device)
		var out passwordhttp.VerificationResponse
		if code != 200 || json.Unmarshal(wire, &out) != nil || !out.Verified || out.Proof == nil {
			t.Fatal("real deletion action proof", op, code, out.Error)
		}
		return string(out.Proof.ProofID)
	}
	// The owner invites the privacy administrator and resends the invitation
	// before either message is sent: the resend replaces the delivery the
	// invitation names, so the send's queued payload is reachable only
	// through its send command. The deletion must retire both.
	var invitations []identity.CommandID
	code, wire, _ := call(owner, "/v1/organization/invitation-send", map[string]any{"organizationID": org, "organizationVersion": uint64(1), "recipientUserID": admin.user, "recipientIdentifierID": admin.identifier}, "deletion-invitation-send", nil)
	var sent organizationhttp.InvitationSendResponse
	if code != 200 || json.Unmarshal(wire, &sent) != nil || !sent.Committed || sent.InvitationID == "" || sent.DeliveryState != "queued" {
		t.Fatal("invitation before deletion", code, string(wire))
	}
	code, wire, _ = call(owner, "/v1/organization/invitation/resend", map[string]any{"organizationID": org, "organizationVersion": uint64(1), "invitationID": sent.InvitationID, "invitationVersion": uint64(1)}, "deletion-invitation-resend", nil)
	var resent organizationhttp.InvitationResendResponse
	if code != 200 || json.Unmarshal(wire, &resent) != nil || !resent.Committed || resent.DeliveryState != "queued" {
		t.Fatal("invitation resend before deletion", code, string(wire))
	}
	invitations = append(invitations, sent.CommandID, resent.CommandID)
	active, err := port.GetLifecycle(ctx, organization.ReadRequest{Authentication: owner.auth, OrganizationID: org, CorrelationID: "deletion-archive-version"})
	if err != nil {
		t.Fatal("active organization read", err)
	}
	if code, wire, _ := call(owner, "/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": active.Organization.Version, "reason": "operator-request", "proofID": proof(organization.Archive)}, "deletion-archive", nil); code != 200 {
		t.Fatal("archive before deletion", code, string(wire))
	}
	// The 30-day restoration window is satisfied by test-only backdating of
	// the archive time before any plan is retained. Each plan captures that
	// same lifecycle_changed_at, so admission's equality check (the plan's
	// archive time against the row's, under the row lock) still holds.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET lifecycle_changed_at=clock_timestamp()-interval '31 days' WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)); err != nil {
		t.Fatal("move the archive past the restoration window", err)
	}
	version := func() uint64 {
		t.Helper()
		v, err := port.GetLifecycle(ctx, organization.ReadRequest{Authentication: owner.auth, OrganizationID: org, CorrelationID: "deletion-version"})
		if err != nil || v.LifecycleState != organization.LifecycleArchived {
			t.Fatal("archived deletion read", err)
		}
		return v.Organization.Version
	}
	plan := func(requestKey string) organizationhttp.DeletionPlanResponse {
		t.Helper()
		code, wire, set := call(owner, "/v1/organization/deletion-plan", map[string]any{"organizationID": org, "organizationVersion": version(), "proofID": proof(organization.Delete)}, requestKey, nil)
		var out organizationhttp.DeletionPlanResponse
		if code != 200 || len(set) != 0 || json.Unmarshal(wire, &out) != nil || out.OrganizationID != org || out.Generation != 1 || len(out.PlanDigest) != 43 {
			t.Fatal("HTTPS deletion plan", code, string(wire))
		}
		return out
	}
	deleteBody := func(p organizationhttp.DeletionPlanResponse, proofID string) map[string]any {
		return map[string]any{"organizationID": org, "organizationVersion": p.OrganizationVersion, "planDigest": p.PlanDigest, "reason": "operator-request", "proofID": proofID}
	}
	remove := func(h organizationTestHuman, body map[string]any, requestKey string) (int, organizationhttp.MutationResponse, []byte) {
		t.Helper()
		code, wire, set := call(h, "/v1/organization/delete", body, requestKey, nil)
		var out organizationhttp.MutationResponse
		if json.Unmarshal(wire, &out) != nil || len(set) != 0 || bytes.Contains(wire, []byte(h.auth.Bearer.Token())) || bytes.Contains(wire, []byte(body["planDigest"].(string))) {
			t.Fatal("deletion response exported custody", string(wire))
		}
		return code, out, wire
	}

	// An uninitialized legal hold is an audited, typed refusal; its keyed
	// retry returns the same refusal.
	first := plan("deletion-plan-uninitialized")
	refusal := deleteBody(first, proof(organization.Delete))
	code, out, wire := remove(owner, refusal, "deletion-uninitialized")
	if code != 409 || out.Error != "hold_uninitialized" || out.Committed || out.Cascade != nil {
		t.Fatal("uninitialized hold admitted deletion", code, string(wire))
	}
	if again, _, replay := remove(owner, refusal, "deletion-uninitialized"); again != code || !bytes.Equal(replay, wire) {
		t.Fatal("the hold refusal changed on replay", again, string(replay))
	}

	// The privacy administrator initializes the hold in Go. Every hold change
	// advances the organization version, so the earlier plan is stale.
	current, err := holds.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: admin.auth, OrganizationID: org, CorrelationID: "deletion-hold-read"})
	if err != nil || current.Record.State != organization.OrganizationHoldUnknown {
		t.Fatal("legal hold read", err)
	}
	if _, err := holds.Change(ctx, organizationpg.OrganizationHoldOperationRequest{Authentication: admin.auth, IdempotencyKey: key("deletion-hold-initialize"), Expected: current.Record, Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "deletion-hold"}, "127.0.0.1"); err != nil {
		t.Fatal("initialize the legal hold", err)
	}
	if code, out, _ := remove(owner, deleteBody(first, proof(organization.Delete)), "deletion-stale"); code != 409 || out.Error != "conflict" || out.Committed {
		t.Fatal("a stale plan was admitted", code)
	}

	// A fresh plan is admitted as deletion-pending; a keyed retry returns the
	// identical result, and restore is refused while the deletion is pending.
	// The plan and its admission share one Idempotency-Key: their native
	// request-key scopes are separate.
	fresh := plan("deletion-current")
	admitted := deleteBody(fresh, proof(organization.Delete))
	code, out, wire = remove(owner, admitted, "deletion-current")
	if code != 200 || !out.Committed || out.Cascade == nil || out.Cascade.CascadeID != fresh.CascadeID || out.Cascade.Generation != 1 || out.Cascade.Status != "deletion-pending" || out.BeforeVersion != fresh.OrganizationVersion || out.AfterVersion != fresh.OrganizationVersion+1 {
		t.Fatal("HTTPS deletion admission", code, string(wire))
	}
	if again, _, replay := remove(owner, admitted, "deletion-current"); again != 200 || !bytes.Equal(replay, wire) {
		t.Fatal("the admission changed on replay", again, string(replay))
	}
	code, wire, _ = call(owner, "/v1/organization/restore", map[string]any{"organizationID": org, "organizationVersion": fresh.OrganizationVersion + 1, "reason": "operator-request", "proofID": proof(organization.Restore)}, "deletion-restore", nil)
	var restored organizationhttp.MutationResponse
	if code != 409 || json.Unmarshal(wire, &restored) != nil || restored.Error != "conflict" || restored.Committed {
		t.Fatal("restore of a pending deletion was not refused as a conflict", code, string(wire))
	}
	var status, cascade string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.state,d.cascade_id FROM organization.organizations o JOIN organization.deletion_cascades d USING(tenant_id,organization_id) WHERE o.tenant_id=$1 AND o.organization_id=$2`, otpTenant, string(org)).Scan(&status, &cascade); err != nil || status != "archived" || cascade != string(fresh.CascadeID) {
		t.Fatal("the deletion-pending cascade is not durable", status, cascade, err)
	}
	proveReferenceOrganizationFixtureDelete(t, ctx, referenceOrganizationFixtureDeleter{t: t, f: f, features: features, owner: owner, admin: admin, call: call, device: device}, org)
	proveReferenceOrganizationDeletionClosure(t, ctx, f, features, org, fresh, invitations, admin)
	if orgKey != "" {
		// The deletion's own revoker revoked the organization's key.
		var status apikey.KeyStatus
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (convert_from(record,'UTF8')::jsonb->>'Status')::int FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, otpTenant, string(orgKey)).Scan(&status); err != nil || status != apikey.KeyRevoked {
			t.Fatal("the deleted organization's key was not revoked", status, err)
		}
	}
	proveReferenceOrganizationDeletionEnableLater(t, ctx, f, c, deps)
}

// Enabling a password history that sorts before the installed delete purpose
// changes that purpose's composed history. The check refuses it as
// MigrationIncompatible instead of letting the earlier replacement drop the
// delete purpose; such a store needs an explicit migration plan.
func proveReferenceOrganizationDeletionEnableLater(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	if c.Passkey != nil {
		return
	}
	later := c
	configureReferencePasskey(t, &later)
	stores, err := reference.ComposeStores(later, deps)
	if err != nil {
		t.Fatal("compose the graph with passkey enabled later", err)
	}
	defer func() {
		bounded, stop := context.WithTimeout(context.Background(), time.Second)
		_ = stores.Close(bounded)
		stop()
	}()
	result, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/password/postgres"}})
	if err != nil || len(result.Statuses) != 1 || result.Statuses[0].Compatibility != reference.MigrationIncompatible {
		t.Fatal("enabling passkey after the delete purpose was not refused as incompatible", result, err)
	}
	// Planning the later selection is refused before any step can run, so
	// there is no plan for ReferenceMigrationApply to execute.
	planned, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: []reference.ModuleID{"identity/password/postgres"}})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || len(planned.Plan.Modules) != 0 {
		t.Fatal("planning passkey after the delete purpose was not refused", err)
	}
	var check string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT pg_get_constraintdef(c.oid) FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_class t ON t.oid=c.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='identity_password' AND t.relname='reauthentication_records' AND c.conname='reauthentication_consumption_complete'`).Scan(&check); err != nil || !strings.Contains(check, "identity.organization.delete") {
		t.Fatal("the live consumption CHECK lost the delete purpose", err)
	}
}

var referenceDeletionEvidenceKey = func() identity.LifecycleAcknowledgementEvidenceKey {
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{43})
	if err != nil {
		panic(err)
	}
	return k
}()

// referenceDeletionAuditKey is audit's retained signing key in the journey.
// It has its own material: the OAuth server key is referenceDeletionKey(50),
// and the same material at another version is refused as shared.
var referenceDeletionAuditKey = func() identity.LifecycleAcknowledgementEvidenceKey {
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{57})
	if err != nil {
		panic(err)
	}
	return k
}()

// The deployment reconciler closes the admitted deletion in Go. The manifest
// is exactly the composed consumers, so the reconciler's own
// acknowledgements complete it; the organization is deleted once, keeping its
// slug for the tombstone.
func proveReferenceOrganizationDeletionClosure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, org organization.ID, plan organizationhttp.DeletionPlanResponse, invitations []identity.CommandID, admin organizationTestHuman) {
	t.Helper()
	composed, err := features.OrganizationDeletionComposedConsumers()
	if err != nil || !slices.Contains(composed, "organization") || !slices.Contains(composed, "identity/session") || !slices.Contains(composed, "audit") || !slices.Contains(composed, "authorization") {
		t.Fatal("the composed deletion consumers leave out an installed consumer", composed, err)
	}
	reconciled, err := features.OrganizationDeletionReconciledConsumers()
	if err != nil || !slices.Contains(reconciled, "organization") || !slices.Contains(reconciled, "identity/session") || !slices.Contains(reconciled, "audit") || !slices.Contains(reconciled, "authorization") {
		t.Fatal("the reconciled consumers are wrong", reconciled, err)
	}
	unwired := slices.DeleteFunc(slices.Clone(composed), func(consumer string) bool { return slices.Contains(reconciled, consumer) })
	var frozen []string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT coalesce(array_agg(consumer_id ORDER BY consumer_id),'{}') FROM organization.deletion_cascade_consumers WHERE tenant_id=$1 AND cascade_id=$2`, otpTenant, string(plan.CascadeID)).Scan(&frozen); err != nil || !slices.Equal(frozen, composed) {
		t.Fatal("the admission did not freeze the composed manifest", frozen, err)
	}
	request := reference.OrganizationDeletionReconcileRequest{OrganizationID: org, CascadeID: plan.CascadeID, Generation: plan.Generation, CorrelationID: "deletion-close"}
	closer, err := features.OrganizationDeletionClosure()
	if err != nil {
		t.Fatal(err)
	}
	// Audit settles only in the closure Work itself.
	settled := slices.DeleteFunc(slices.Clone(reconciled), func(consumer string) bool { return consumer == "audit" })
	scimComposed := slices.Contains(composed, "scim")
	if scimComposed {
		seedReferenceDeletionSCIMConnection(t, ctx, f, org)
	}
	if slices.Contains(composed, "identity/delivery") {
		proveReferenceOrganizationDeletionDelivery(t, ctx, f, features, closer, org, plan, request, reconciled, invitations)
	}
	if scimComposed {
		proveReferenceOrganizationDeletionSCIMWaiver(t, ctx, f, features, closer, org, plan, request, reconciled, admin)
	}
	if len(unwired) > 0 {
		proveReferenceOrganizationDeletionPending(t, ctx, f, features, closer, org, plan, request, composed, reconciled, settled)
	}
	closed := organization.CascadeDeleted
	if scimComposed {
		closed = organization.CascadeCompletedLocalWithExternalLimitation
	}
	got, err := features.ReconcileOrganizationDeletion(ctx, request)
	if err != nil || got != closed {
		t.Fatal("the reconciler did not close the deletion", got, closed, err)
	}
	if again, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || again != closed {
		t.Fatal("a closed deletion did not answer its closure", again, err)
	}
	var state, name, slug string
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.state,o.name,o.slug,(SELECT count(*)::int FROM organization.memberships m WHERE m.tenant_id=o.tenant_id AND m.organization_id=o.organization_id AND m.state='active') FROM organization.organizations o WHERE o.tenant_id=$1 AND o.organization_id=$2`, otpTenant, string(org)).Scan(&state, &name, &slug, &active); err != nil || state != "deleted" || name != "deleted" || slug != "reference-deletion" || active != 0 {
		t.Fatal("the closed organization is not a tombstone", state, name, slug, active, err)
	}
	// The closure applied audit once: one receipt kept by audit and one
	// audit acknowledgement counted by the closure.
	cascade, err := base64.RawURLEncoding.DecodeString(string(plan.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	var receipts, audits, authorizations int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*)::int FROM audit.organization_deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2),
 (SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$3 AND consumer_id='audit'),
 (SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$3 AND consumer_id='authorization' AND status='applied')`, otpTenant, cascade, string(plan.CascadeID)).Scan(&receipts, &audits, &authorizations); err != nil || receipts != 1 || audits != 1 || authorizations != 1 {
		t.Fatal("the closure did not apply audit and authorization exactly once", receipts, audits, authorizations, err)
	}
	if slices.Contains(composed, "identity/delivery") {
		var deliveryAck string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT string_agg(status,',') FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/delivery'`, otpTenant, string(plan.CascadeID)).Scan(&deliveryAck); err != nil || deliveryAck != "applied" {
			t.Fatal("the delivery consumer did not acknowledge applied once through the reconciler", deliveryAck, err)
		}
	}
	if slices.Contains(composed, "oauth-server") {
		if !slices.Contains(reconciled, "oauth-server") || !slices.Contains(reconciled, "oauth-server/oidc") || slices.Contains(unwired, "oauth-server") || slices.Contains(unwired, "oauth-server/oidc") {
			t.Fatal("the OAuth server consumers were not reconciled", reconciled)
		}
		var oauthAcks []string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT coalesce(array_agg(consumer_id||':'||status ORDER BY consumer_id),'{}') FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id IN ('oauth-server','oauth-server/oidc')`,
			otpTenant, string(plan.CascadeID)).Scan(&oauthAcks); err != nil || !slices.Equal(oauthAcks, []string{"oauth-server:not-applicable", "oauth-server/oidc:not-applicable"}) {
			t.Fatal("the OAuth server consumers did not each acknowledge once through the reconciler", oauthAcks, err)
		}
	}
	t.Log("organization deletion closure proof complete")
}

// installReferenceOrganizationDeletionIndex applies the native session index
// a graph with organization deletion requires, as an operator would before
// readiness. Graphs without deletion have no such history.
func installReferenceOrganizationDeletionIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	source, err := stores.OrganizationDeletionSessionMigrationSource()
	if err != nil {
		return
	}
	applyReferenceNativeHistory(t, ctx, pool, reference.OrganizationDeletionSessionMigrationNamespace, source)
	// A graph composing the identity/delivery consumer also needs the
	// organization owner's invitation delivery index.
	if source, err = stores.OrganizationDeletionDeliveryMigrationSource(); err == nil {
		applyReferenceNativeHistory(t, ctx, pool, reference.OrganizationDeletionDeliveryMigrationNamespace, source)
	}
}

// applyReferenceNativeHistory applies one native-only history with the native
// runner under its namespace, outside any transaction.
func applyReferenceNativeHistory(t *testing.T, ctx context.Context, pool *database.Pool, namespace string, source migrations.Source) {
	t.Helper()
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	if backend, err = backend.ForNamespace(namespace); err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native history", namespace, err)
	}
}

// proveReferenceOrganizationDeletionPending checks a deletion with composed
// consumers no reconciler runs pends, retries add nothing, and then plays
// test-only stand-ins for exactly those consumers.
func proveReferenceOrganizationDeletionPending(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, closer *organizationpg.DeletionClosureService, org organization.ID, plan organizationhttp.DeletionPlanResponse, request reference.OrganizationDeletionReconcileRequest, composed, reconciled, settled []string) {
	t.Helper()
	// A composed consumer no reconciler runs keeps the deletion pending.
	if got, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || got != organization.CascadeDeletionPending {
		t.Fatal("a deletion with unwired consumers did not pend", got, err)
	}
	done, err := closer.SettledConsumers(ctx, otpTenant, org, plan.CascadeID, plan.Generation)
	if err != nil || !slices.Equal(done, settled) {
		t.Fatal("the reconciler did not acknowledge exactly its consumers", done, settled, err)
	}
	var rows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2`, otpTenant, string(plan.CascadeID)).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if again, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || again != organization.CascadeDeletionPending {
		t.Fatal("a retried reconcile changed", again, err)
	}
	var after int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2`, otpTenant, string(plan.CascadeID)).Scan(&after); err != nil || after != rows {
		t.Fatal("a retried reconcile added acknowledgements", rows, after, err)
	}
	// Test-only stand-ins for the composed consumers not wired yet; the
	// reconciler then closes the deletion as deleted.
	profile, event, err := closer.AdmissionEvent(ctx, otpTenant, org, plan.CascadeID, plan.Generation)
	if err != nil {
		t.Fatal(err)
	}
	for _, consumer := range composed {
		if slices.Contains(reconciled, consumer) {
			continue
		}
		ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(plan.CascadeID), Generation: plan.Generation, ConsumerID: consumer, ContractVersion: 1,
			EventProfile: profile, EventID: event, EventSchemaMajor: 1, CheckpointVersion: 3, MutationVersion: 3,
			Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: time.Now().UnixMicro()}, referenceExternalConsumerKey(consumer))
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = closer.Acknowledge(ctx, tx, otpTenant, org, ack); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("stand-in", consumer, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// issueReferenceDeletionOrganizationKey issues one organization-owned key
// for org through a bearer graph on the same database, as the archive-key
// proof does: API-key management needs a password bearer session.
func issueReferenceDeletionOrganizationKey(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin string, owner organizationTestHuman, org organization.ID) apikey.KeyID {
	t.Helper()
	bearerConfig := c
	signin, selected, transport := *c.PasswordSignin, *c.Organization, *c.HTTPOrganization
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	selected.Lifecycle, selected.Deletion, transport.Archive, transport.Restore, transport.DeletionPlan, transport.Delete = nil, nil, false, false, false, false
	bearerConfig.PasswordSignin, bearerConfig.HTTPPasswordSignin = &signin, nil
	bearerConfig.Organization, bearerConfig.HTTPOrganization = &selected, &transport
	bearerConfig.LocalePreferences, bearerConfig.HTTPLocalePreferences = nil, nil
	bearerConfig.PasswordVerification, bearerConfig.HTTPPasswordVerification = nil, nil
	bearerConfig.PasswordChange, bearerConfig.HTTPPasswordChange = nil, nil
	_, bearerFeatures := composeReferenceAPIKeyGraph(t, bearerConfig, deps, workerConfigs)
	if err := bearerFeatures.Initialize(ctx); err != nil {
		t.Fatal("bearer key graph startup", err)
	}
	keys, err := bearerFeatures.APIKeys()
	if err != nil {
		t.Fatal("bearer API keys", err)
	}
	creator := referenceAPIKeyBearer(t, ctx, bearerFeatures, bearerConfig, origin, owner.user)
	idempotency, err := identity.NewIdempotencyKey([]byte("deletion-organization-key"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := keys.CreateOrganization(ctx, apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: creator, IdempotencyKey: idempotency, Name: "deletion-key", Permissions: []string{"invoice.read"},
		ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"}, OrganizationID: apikey.OrganizationID(org)})
	if err != nil {
		t.Fatal("organization key issuance", err)
	}
	record, ok := result.Record()
	if !ok || record.Status == apikey.KeyRevoked {
		t.Fatal("the issued organization key is not live")
	}
	return record.ID
}

// proveReferenceOrganizationDeletionDelivery runs the identity/delivery
// consumer against the organization owner's real invitation tables. The
// resent invitation's message is first put with the provider before its
// expiry (the one direct SQL here, standing in for a provider still holding
// it): the reconciler retires the send's queued payload, which only its send
// command names, and the deletion pends without the delivery
// acknowledgement. Once the provider settles that message the delivery
// consumer acknowledges applied.
func proveReferenceOrganizationDeletionDelivery(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, closer *organizationpg.DeletionClosureService, org organization.ID, plan organizationhttp.DeletionPlanResponse, request reference.OrganizationDeletionReconcileRequest, reconciled []string, invitations []identity.CommandID) {
	t.Helper()
	if !slices.Contains(reconciled, "identity/delivery") || len(invitations) != 2 {
		t.Fatal("the delivery consumer is not reconciled", reconciled, invitations)
	}
	command := func(id identity.CommandID) []byte {
		raw, err := base64.RawURLEncoding.DecodeString(string(id))
		if err != nil || len(raw) != 16 {
			t.Fatal("invitation command", id, err)
		}
		return raw
	}
	send, resend := command(invitations[0]), command(invitations[1])
	payload := func(id []byte) (string, bool) {
		t.Helper()
		var state string
		var held bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state,ciphertext IS NOT NULL FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2`, otpTenant, id).Scan(&state, &held); err != nil {
			t.Fatal("invitation delivery", err)
		}
		return state, held
	}
	for _, id := range [][]byte{send, resend} {
		if state, held := payload(id); state != "planned" || !held {
			t.Fatal("an invitation message was not queued before the deletion", state, held)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.delivery_intents SET state='submitted' WHERE tenant_id=$1 AND command_id=$2`, otpTenant, resend); err != nil {
		t.Fatal("hand the resent message to the provider", err)
	}
	if got, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || got != organization.CascadeDeletionPending {
		t.Fatal("a deletion with an invitation message at the provider did not pend", got, err)
	}
	if state, held := payload(send); state != "cancelled" || held {
		t.Fatal("the send's queued payload a resend replaced was not retired", state, held)
	}
	if state, held := payload(resend); state != "submitted" || !held {
		t.Fatal("a payload at the provider before its expiry was erased", state, held)
	}
	done, err := closer.SettledConsumers(ctx, otpTenant, org, plan.CascadeID, plan.Generation)
	if err != nil || slices.Contains(done, "identity/delivery") {
		t.Fatal("the waiting delivery consumer acknowledged", done, err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.delivery_intents SET state='confirmed',ciphertext=NULL,envelope_key_id=NULL,payload_erased_at=clock_timestamp() WHERE tenant_id=$1 AND command_id=$2`, otpTenant, resend); err != nil {
		t.Fatal("the provider settles the resent message", err)
	}
	t.Log("organization deletion delivery proof complete")
}

// seedReferenceDeletionSCIMConnection stands in for a SCIM connection the
// organization kept when it was archived (the one direct SQL here: this graph
// composes no SCIM connection writer). It is a bootstrap connection, so no
// managed connection names it.
func seedReferenceDeletionSCIMConnection(t *testing.T, ctx context.Context, f liveStores, org organization.ID) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 VALUES($1,$2,'reference-bootstrap-provider','AAAAAAAAAAAAAAAAAAAAAw','AAAAAAAAAAAAAAAAAAAADA',sha256('credential'),sha256('configuration'),1,'active',
 clock_timestamp()+interval '1 day',1,1,'AAAAAAAAAAAAAAAAAAAADQ',sha256('effect'))`, otpTenant, string(org)); err != nil {
		t.Fatal("seed the organization's SCIM connection", err)
	}
}

// proveReferenceOrganizationDeletionSCIMWaiver checks the reconciler left
// scim pending on the undeleted connection while scim/organization settled
// not applicable through its own observation, then plays scim's unsupported
// external delete (a test-only sealed limited acknowledgement: the SCIM
// connection deletion records no provider outcome yet) and has the privacy
// administrator waive it through the Reference accessor.
func proveReferenceOrganizationDeletionSCIMWaiver(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, closer *organizationpg.DeletionClosureService, org organization.ID, plan organizationhttp.DeletionPlanResponse, request reference.OrganizationDeletionReconcileRequest, reconciled []string, admin organizationTestHuman) {
	t.Helper()
	if !slices.Contains(reconciled, "scim") || !slices.Contains(reconciled, "scim/organization") {
		t.Fatal("the SCIM consumers are not reconciled", reconciled)
	}
	if got, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || got != organization.CascadeDeletionPending {
		t.Fatal("a deletion with an undeleted SCIM connection did not pend", got, err)
	}
	// A retried pending reconcile adds no acknowledgement and changes none.
	snapshot := func() string {
		t.Helper()
		var rows string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT coalesce(string_agg(consumer_id||':'||status||':'||encode(digest,'hex'),',' ORDER BY consumer_id,occurred_at),'') FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2`, otpTenant, string(plan.CascadeID)).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := snapshot()
	if again, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || again != organization.CascadeDeletionPending {
		t.Fatal("a retried pending reconcile changed its status", again, err)
	}
	if after := snapshot(); after != before {
		t.Fatal("a retried pending reconcile changed the acknowledgements", before, after)
	}
	var acks []string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT coalesce(array_agg(consumer_id||':'||status ORDER BY consumer_id),'{}') FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id IN ('scim','scim/organization')`,
		otpTenant, string(plan.CascadeID)).Scan(&acks); err != nil || !slices.Equal(acks, []string{"scim/organization:not-applicable"}) {
		t.Fatal("the SCIM observers did not settle exactly scim/organization", acks, err)
	}
	profile, event, err := closer.AdmissionEvent(ctx, otpTenant, org, plan.CascadeID, plan.Generation)
	if err != nil {
		t.Fatal(err)
	}
	limited, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(plan.CascadeID), Generation: plan.Generation, ConsumerID: "scim", ContractVersion: 1,
		EventProfile: profile, EventID: event, EventSchemaMajor: 1, CheckpointVersion: 3, MutationVersion: 3,
		Status: identity.LifecycleAcknowledgementLimited, LimitationCode: identity.LifecycleLimitationExternalOperationUnsupported, OccurredAtMicroseconds: time.Now().UnixMicro()}, referenceDeletionKey(55))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = closer.Acknowledge(ctx, tx, otpTenant, org, limited); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("record scim's unsupported external delete", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || got != organization.CascadeDeletionPending {
		t.Fatal("an unwaived limited consumer did not keep the deletion pending", got, err)
	}
	var raw []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT digest FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='scim' ORDER BY occurred_at DESC LIMIT 1`, otpTenant, string(plan.CascadeID)).Scan(&raw); err != nil || len(raw) != 32 {
		t.Fatal("read scim's acknowledgement digest", err)
	}
	var digest [32]byte
	copy(digest[:], raw)
	waivers, err := features.OrganizationDeletionWaivers()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("deletion-scim-waiver"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := waivers.Waive(ctx, organizationpg.DeletionWaiverOperationRequest{Authentication: admin.auth, IdempotencyKey: key, OrganizationID: org, CascadeID: plan.CascadeID, Generation: plan.Generation,
		ConsumerID: "scim", AcknowledgementDigest: digest, Purpose: "external-delete-unsupported", CorrelationID: "deletion-scim-waiver"}, "127.0.0.1"); err != nil {
		t.Fatal("the privacy administrator did not waive scim's unsupported external delete", err)
	}
	t.Log("organization deletion SCIM waiver proof complete")
}
