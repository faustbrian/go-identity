package reference

import (
	"context"
	"errors"
	"fmt"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	apikeyvalkey "github.com/faustbrian/go-identity/apikey/valkey"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	sessionvalkey "github.com/faustbrian/go-identity/session/valkey"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"io"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// OrganizationDeletionConfiguration selects native organization deletion up
// to deletion-pending. It requires Lifecycle. Primary must select
// identity.organization.delete with the lifecycle audience, bearer transport
// and no CSRF keys. Profile is the deletion profile; its Consumers is the
// manifest each admitted deletion freezes, and it must name exactly the
// consumers this graph composes (OrganizationDeletionComposedConsumers),
// never more or fewer, so no installed consumer is left out. Hold
// selects the membership-free, tenant-bound privacy administrator that alone
// initializes, places and releases a legal hold; it adds no HTTP route.
// CascadeKey is the nonzero deployment secret the plan route derives cascade
// IDs with; keep it stable. Closure selects the deployment reconciler that
// records consumer acknowledgements and closes admitted deletions; it adds no
// HTTP route.
type OrganizationDeletionConfiguration struct {
	Primary    passwordpg.ActionPrimaryConfig
	Profile    organization.DeletionPreparationConfig
	Hold       organization.OrganizationHoldConfig
	CascadeKey [32]byte
	Closure    OrganizationDeletionClosureConfiguration
}

// OrganizationDeletionClosureConfiguration selects the deployment service
// account that closes admitted deletions. Authorization must allow exactly
// that account organization.deletion.close on the organization resource. Each
// deletion closes against the consumer manifest it froze at admission.
// EvidenceKey seals the organization's own acknowledgement; each wired
// consumer seals its own with its own key. SessionEvidenceKey and
// SessionBatchLimit (sessions revoked per pass) are required;
// SessionCacheEvidenceKey when the session cache is composed;
// APIKeyEvidenceKey and APIKeyCacheEvidenceKey when API keys (and their
// cache) are composed with the organization archive revoker. A composed
// consumer the reconciler does not run keeps every deletion pending: audit and
// authorization until their consumers are wired, and API keys composed
// without APIKey.OrganizationArchive. Every consumer
// writes in the one PostgreSQL database the graph owns, so its effect and its
// acknowledgement commit together.
type OrganizationDeletionClosureConfiguration struct {
	// SCIMCascade, when set, deletes the deleted organization's SCIM
	// connections through their connection deletion cascade before the scim
	// consumers observe them; see OrganizationDeletionSCIMCascadeConfiguration.
	SCIMCascade             *OrganizationDeletionSCIMCascadeConfiguration
	ActorID                 identity.ActorID
	Authorization           authorization.Service
	EvidenceKey             identity.LifecycleAcknowledgementEvidenceKey
	SessionEvidenceKey      identity.LifecycleAcknowledgementEvidenceKey
	SessionCacheEvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	APIKeyEvidenceKey       identity.LifecycleAcknowledgementEvidenceKey
	APIKeyCacheEvidenceKey  identity.LifecycleAcknowledgementEvidenceKey
	SessionBatchLimit       int
	// AuthorizationEvidenceKey seals the authorization consumer, which
	// removes the deleted organization's grants AuthorizationBatchLimit
	// (1..1000) at a time.
	AuthorizationEvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	AuthorizationBatchLimit  int
	// AuthorizationCacheEvidenceKey seals the authorization/valkey consumer
	// when SSOProviderDeletionAuthorizationCache composes it.
	AuthorizationCacheEvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	// AuditEvidenceKeys is audit's retained signing-key snapshot and
	// AuditEvidenceKeyVersion its current key. The closure applies the audit
	// consumer itself and needs audit migration 15 and its receipt grant.
	AuditEvidenceKeys       map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	AuditEvidenceKeyVersion uint32
	// OAuthServerEvidenceKey seals the oauth-server consumer, which revokes
	// the deleted organization's API-key exchange and membership
	// session-access grants OAuthBatchLimit (1..1000) at a time, and
	// OIDCEvidenceKey the oauth-server/oidc consumer, which holds no
	// organization grant. Each is required when its consumer is composed.
	OAuthServerEvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	OIDCEvidenceKey        identity.LifecycleAcknowledgementEvidenceKey
	OAuthBatchLimit        int
	// DeliveryEvidenceKey seals the identity/delivery consumer, which retires
	// the deleted organization's invitation payloads DeliveryBatchLimit
	// (1..16) at a time with their protected delivery audit transitions,
	// attributed to DeliveryAuditActorID, DeliveryAuditCorrelationID and the
	// DeliveryAuditPolicyID policy at DeliveryAuditPolicyVersion. All are
	// required when the delivery consumer is composed, which also requires
	// delivery state tracking.
	DeliveryEvidenceKey        identity.LifecycleAcknowledgementEvidenceKey
	DeliveryBatchLimit         int
	DeliveryAuditActorID       identity.ActorID
	DeliveryAuditCorrelationID string
	DeliveryAuditPolicyID      string
	DeliveryAuditPolicyVersion uint64
	// SCIMEvidenceKey and SCIMOrganizationEvidenceKey seal the scim and
	// scim/organization consumers, which observe the deleted organization's
	// SCIM connections and name at most SCIMBatchLimit (1..1000) still
	// blocking them. All three are required when SCIM is composed.
	SCIMEvidenceKey             identity.LifecycleAcknowledgementEvidenceKey
	SCIMOrganizationEvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	SCIMBatchLimit              int
	// APIKeyRevoker is the service actor that revokes a deleted
	// organization's keys when APIKey.OrganizationOwned is selected without
	// APIKey.OrganizationArchive, and only then. Provision it like the archive
	// revoker: identity.apikey.organization-archive-revoke on resource
	// organization.
	APIKeyRevoker *APIKeyOrganizationArchiveConfiguration
	// ImpersonationEvidenceKey seals the identity/impersonation consumer,
	// required when Impersonation is composed.
	ImpersonationEvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	// SSOEvidenceKey seals the sso consumer, required when enterprise SSO is
	// composed.
	SSOEvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	// SSOEvidenceKeyVersion is SSOEvidenceKey's version.
	SSOEvidenceKeyVersion uint32
	// SSORevocation is the service actor that revokes a deleted
	// organization's enterprise OAuth2 grants, required exactly when
	// EnterpriseOAuth2.GrantRevocation is composed; there is no fallback to
	// the grant owner's browser session. Provision it for
	// identity.sso.organization-deletion.revoke-grant on resource
	// identity.user.
	SSORevocation *OrganizationDeletionSSORevocationConfiguration
	// ExternalConsumerKeys holds the evidence keys, current and retained,
	// of each composed consumer the reconciler does not run; such a consumer
	// acknowledges through OrganizationDeletionClosure. Every one needs its
	// own entry, and no other consumer may have one. The closure records an
	// acknowledgement only under its own consumer's keys, so every key needs
	// its own material, at any version.
	ExternalConsumerKeys map[string][]identity.LifecycleAcknowledgementEvidenceKey
}

// organizationDeletionConsumerKeys returns each composed consumer's own
// evidence keys: the reconciled consumers' configured keys, audit's retained
// snapshot and the external consumers' entries. A composed consumer without
// keys, an external entry for a consumer that is reconciled or not
// composed, or the same key material twice at any version is refused.
func organizationDeletionConsumerKeys(composed, reconciled []string, k OrganizationDeletionClosureConfiguration) (map[string][]identity.LifecycleAcknowledgementEvidenceKey, error) {
	refused := identity.InvalidInputError{Field: "reference_organization_deletion_consumer_keys"}
	own := map[string]identity.LifecycleAcknowledgementEvidenceKey{
		"organization": k.EvidenceKey, "identity/session": k.SessionEvidenceKey, "identity/session/valkey": k.SessionCacheEvidenceKey,
		"identity/apikey": k.APIKeyEvidenceKey, "identity/apikey/valkey": k.APIKeyCacheEvidenceKey,
		"authorization": k.AuthorizationEvidenceKey, "authorization/valkey": k.AuthorizationCacheEvidenceKey,
		"oauth-server": k.OAuthServerEvidenceKey, "oauth-server/oidc": k.OIDCEvidenceKey, "identity/delivery": k.DeliveryEvidenceKey,
		"scim": k.SCIMEvidenceKey, "scim/organization": k.SCIMOrganizationEvidenceKey, "identity/impersonation": k.ImpersonationEvidenceKey,
		"sso": k.SSOEvidenceKey,
	}
	keys := make(map[string][]identity.LifecycleAcknowledgementEvidenceKey, len(composed))
	for _, consumer := range reconciled {
		if consumer == "audit" {
			versions := slices.Sorted(maps.Keys(k.AuditEvidenceKeys))
			for _, version := range versions {
				keys["audit"] = append(keys["audit"], k.AuditEvidenceKeys[version])
			}
			continue
		}
		key, ok := own[consumer]
		if !ok || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, refused
		}
		keys[consumer] = []identity.LifecycleAcknowledgementEvidenceKey{key}
	}
	for consumer, list := range k.ExternalConsumerKeys {
		if !slices.Contains(composed, consumer) || slices.Contains(reconciled, consumer) || len(list) == 0 {
			return nil, refused
		}
		keys[consumer] = slices.Clone(list)
	}
	// Every key needs its own material: a holder of material can seal under
	// any version, so the same material twice, at any version, is refused.
	var all []identity.LifecycleAcknowledgementEvidenceKey
	for _, consumer := range composed {
		if len(keys[consumer]) == 0 {
			return nil, refused
		}
		for _, key := range keys[consumer] {
			if key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
				return nil, refused
			}
			for _, earlier := range all {
				if key.SameMaterial(earlier) {
					return nil, refused
				}
			}
			all = append(all, key)
		}
	}
	return keys, nil
}

// Format redacts retained primary configuration and keys.
func (OrganizationDeletionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationDeletionConfiguration(redacted)")
}

// MarshalJSON rejects export of deployment custody.
func (OrganizationDeletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of deployment custody.
func (OrganizationDeletionConfiguration) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// organizationDeletionState owns the native deletion and legal-hold services.
// The plan service checks its guarded index at construction, so it is built
// on first use, after migration, and kept only once construction succeeds.
type organizationDeletionState struct {
	operations *organizationpg.OperationService
	config     organizationpg.DeletionPlanConfig
	holds      *organizationpg.OrganizationHoldService
	closure    *organizationpg.DeletionClosureService
	composed   []string
	reconciled []string
	key        identity.LifecycleAcknowledgementEvidenceKey
	tenant     identity.TenantID
	pool       *database.Pool
	sessions   *sessionpg.OrganizationDeletionSessionConsumer
	cache      *sessionvalkey.OrganizationDeletionCacheConsumer
	keys       OrganizationDeletionClosureConfiguration
	// sessionSchema is the session store schema the consumer reads.
	sessionSchema string
	// oauth selects the OAuth server consumers.
	oauth organizationDeletionOAuth
	// delivery is the identity/delivery consumer; nil when not composed.
	delivery *organizationDeletionDelivery
	// waivers is the privacy administrator's waiver owner.
	waivers    *organizationpg.DeletionWaiverService
	cascadeKey [32]byte
	// scimCascade deletes the organization's SCIM connections; nil when
	// Closure.SCIMCascade is not selected.
	scimCascade *organizationDeletionSCIMCascade
	// ssoRevocationEndpoints is the composed grant revocation's endpoint,
	// where the sso consumer's service actor revokes.
	ssoRevocationEndpoints []ssopg.ProviderGrantRevocationEndpoint
	mu                     sync.Mutex
	plans                  *organizationpg.DeletionPlanService
}

func composeOrganizationDeletion(c StoreConfiguration, profiles referenceWorkflowProfiles, pool *database.Pool, envelopeKeys envelope.KeyProvider, sessionOwner *sessionState, n OrganizationConfiguration, proofs *passwordVerificationState, operations *organizationpg.OperationService, totp, otp, securityKey *passwordpg.ActionPrimarySource) (*organizationDeletionState, error) {
	d := n.Deletion
	primary := d.Primary
	if n.Lifecycle == nil || d.CascadeKey == ([32]byte{}) || proofs == nil || proofs.native == nil || primary.Action != string(organization.Delete) || primary.Audience != n.Core.Lifecycle.ProofAudience || primary.Transport != session.CredentialBearer || len(primary.CSRFKeys) != 0 {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	source, err := passwordpg.NewActionPrimarySource(proofs.native, primary)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_primary"}
	}
	// The manifest is exactly the composed consumers at their contract
	// versions: an installed consumer can be neither left out nor added.
	composed := organizationDeletionComposedConsumers(c, profiles)
	if len(d.Profile.Consumers) != len(composed) {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_consumers"}
	}
	for i, consumer := range composed {
		if d.Profile.Consumers[i] != organization.NewDeletionConsumerContract(consumer, 1) {
			return nil, identity.InvalidInputError{Field: "reference_organization_deletion_consumers"}
		}
	}
	zero := identity.LifecycleAcknowledgementEvidenceKey{}
	if d.Closure.EvidenceKey == zero || d.Closure.SessionEvidenceKey == zero || d.Closure.SessionBatchLimit < 1 || d.Closure.SessionBatchLimit > 1000 || pool == nil || sessionOwner == nil ||
		c.Session == nil || slices.Contains(composed, "identity/session/valkey") && d.Closure.SessionCacheEvidenceKey == zero ||
		slices.Contains(composed, "identity/apikey") && d.Closure.APIKeyEvidenceKey == zero ||
		slices.Contains(composed, "identity/apikey/valkey") && d.Closure.APIKeyCacheEvidenceKey == zero ||
		d.Closure.AuthorizationEvidenceKey == zero || d.Closure.AuthorizationBatchLimit < 1 || d.Closure.AuthorizationBatchLimit > 1000 ||
		slices.Contains(composed, "authorization/valkey") && d.Closure.AuthorizationCacheEvidenceKey == zero ||
		slices.Contains(composed, "identity/impersonation") && d.Closure.ImpersonationEvidenceKey == zero ||
		slices.Contains(composed, "sso") && (d.Closure.SSOEvidenceKey == zero || d.Closure.SSOEvidenceKeyVersion == 0) ||
		slices.Contains(composed, "scim") && (d.Closure.SCIMEvidenceKey == zero || d.Closure.SCIMOrganizationEvidenceKey == zero || d.Closure.SCIMBatchLimit < 1 || d.Closure.SCIMBatchLimit > 1000) ||
		d.Closure.AuditEvidenceKeyVersion == 0 || len(d.Closure.AuditEvidenceKeys) > 64 || d.Closure.AuditEvidenceKeys[d.Closure.AuditEvidenceKeyVersion] == zero {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_closure"}
	}
	revocation := slices.Contains(composed, "sso") && c.EnterpriseOAuth2 != nil && c.EnterpriseOAuth2.GrantRevocation != nil
	if revocation != (d.Closure.SSORevocation != nil) || d.Closure.SSORevocation != nil && d.Closure.SSORevocation.ActorID == "" {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_sso_revocation"}
	}
	organizationKeys := c.APIKey != nil && c.APIKey.OrganizationOwned
	if (organizationKeys && c.APIKey.OrganizationArchive == nil) != (d.Closure.APIKeyRevoker != nil) {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_api_key_revoker"}
	}
	for version, key := range d.Closure.AuditEvidenceKeys {
		if version == 0 || key == zero {
			return nil, identity.InvalidInputError{Field: "reference_organization_deletion_closure"}
		}
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_audit"}
	}
	auditKeys, auditVersion := maps.Clone(d.Closure.AuditEvidenceKeys), d.Closure.AuditEvidenceKeyVersion
	sessions, err := sessionpg.NewOrganizationDeletionSessionConsumer(pool, sessionpg.OrganizationDeletionSessionConsumerConfig{Repository: c.Session.Native.Execution.Repository, EvidenceKey: d.Closure.SessionEvidenceKey, Limit: d.Closure.SessionBatchLimit})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_session"}
	}
	var cache *sessionvalkey.OrganizationDeletionCacheConsumer
	if slices.Contains(composed, "identity/session/valkey") {
		if sessionOwner.cache == nil || sessionOwner.cache.native == nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_deletion_session_cache"}
		}
		if cache, err = sessionvalkey.NewOrganizationDeletionCacheConsumer(sessionOwner.cache.native, d.Closure.SessionCacheEvidenceKey); err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_deletion_session_cache"}
		}
	}
	oauth, err := composeOrganizationDeletionOAuth(c, profiles, composed, d.Closure)
	if err != nil {
		return nil, err
	}
	deliveries, err := composeOrganizationDeletionDelivery(c, envelopeKeys, composed, d.Closure)
	if err != nil {
		return nil, err
	}
	config := organizationpg.DeletionPlanConfig{Profile: d.Profile, Primary: source, TOTPPrimary: totp, OTPPrimary: otp, SecurityKeyPrimary: securityKey}
	// Every check that needs no database runs now, so misconfiguration fails
	// startup instead of every request.
	if d.Profile.ProofAudience != n.Core.Lifecycle.ProofAudience || organizationpg.ValidateDeletionPlanConfig(operations, config) != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_profile"}
	}
	holds, err := organizationpg.NewOrganizationHoldService(operations, d.Hold)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_legal_hold"}
	}
	waivers, err := organizationpg.NewDeletionWaiverService(operations, d.Hold)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_waiver"}
	}
	reconciled := organizationDeletionReconciledConsumers(composed, c)
	consumerKeys, err := organizationDeletionConsumerKeys(composed, reconciled, d.Closure)
	if err != nil {
		return nil, err
	}
	closure, err := organizationpg.NewDeletionClosureService(operations, organizationpg.DeletionClosureConfig{ActorID: d.Closure.ActorID, Authorization: d.Closure.Authorization, ConsumerKeys: consumerKeys,
		// The closure applies the audit consumer in its own Work.
		Audit: func(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, in organizationpg.DeletionAuditInput) (identity.LifecycleAcknowledgementV1, error) {
			return audits.ApplyOrganizationDeletionAcknowledgement(ctx, w, owner, command, auditpg.OrganizationDeletionAcknowledgementScope{OrganizationID: string(in.OrganizationID), CascadeID: identity.CascadeID(in.CascadeID),
				Generation: in.Generation, EventID: in.EventID, ContractVersion: in.ContractVersion, Admission: in.Admission}, auditVersion, auditKeys)
		}})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_closure"}
	}
	return &organizationDeletionState{operations: operations, config: config, holds: holds, closure: closure, composed: composed, reconciled: reconciled, key: d.Closure.EvidenceKey, tenant: d.Hold.Profile.TenantID, pool: pool, sessions: sessions, cache: cache, keys: d.Closure, sessionSchema: c.Session.Native.Execution.Repository.Schema, oauth: oauth, delivery: deliveries, waivers: waivers, cascadeKey: d.CascadeKey, ssoRevocationEndpoints: ssoOrganizationDeletionRevocationEndpoints(c)}, nil
}

func (s *organizationDeletionState) service(ctx context.Context) (*organizationpg.DeletionPlanService, error) {
	s.mu.Lock()
	plans := s.plans
	s.mu.Unlock()
	if plans != nil {
		return plans, nil
	}
	// The readiness query runs outside the lock. Configuration was validated
	// at startup, so any failure here is the database not being ready.
	built, err := organizationpg.NewDeletionPlanService(ctx, s.operations, s.config)
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plans == nil {
		s.plans = built
	}
	return s.plans, nil
}

// RetainDeletionPlan implements organizationhttp.DeletionPlanner.
func (s *organizationDeletionState) RetainDeletionPlan(ctx context.Context, r organizationhttp.DeletionPlanOperationRequest) (organization.DeletionPlan, error) {
	plans, err := s.service(ctx)
	if err != nil {
		return organization.DeletionPlan{}, err
	}
	custody, err := plans.Retain(ctx, organizationpg.DeletionPlanRequest{Authentication: r.Authentication, IdempotencyKey: r.IdempotencyKey, Key: r.Key, OrganizationVersion: r.OrganizationVersion, CorrelationID: r.CorrelationID, Proof: r.Proof})
	if err != nil {
		return organization.DeletionPlan{}, err
	}
	_, plan, err := custody.Original()
	return plan, err
}

// Delete implements organizationhttp.Deleter.
func (s *organizationDeletionState) Delete(ctx context.Context, r organizationhttp.DeletionOperationRequest, network string) (organization.StoreResult, *organization.LifecycleCascadeResult, error) {
	plans, err := s.service(ctx)
	if err != nil {
		return organization.StoreResult{}, nil, err
	}
	result, err := plans.Admit(ctx, organizationpg.DeletionAdmissionRequest{Authentication: r.Authentication, IdempotencyKey: r.IdempotencyKey, OrganizationID: r.OrganizationID, OrganizationVersion: r.OrganizationVersion, PlanDigest: r.PlanDigest, Proof: r.Proof, Reason: r.Reason, CorrelationID: r.CorrelationID}, network)
	return result.StoreResult, result.Cascade, err
}

// OrganizationLegalHolds returns the native legal-hold owner selected by
// OrganizationConfiguration.Deletion. It performs no IO. Holds are
// administered in Go only; no HTTP route places, releases or initializes them.
func (f FeatureSet) OrganizationLegalHolds() (*organizationpg.OrganizationHoldService, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if f.state.features.organization.deletion == nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	return f.state.features.organization.deletion.holds, nil
}

// OrganizationDeletionClosure returns the native deletion reconciler selected
// by OrganizationConfiguration.Deletion. It performs no IO. Closure runs in Go
// or a worker only; no HTTP route acknowledges or closes a deletion.
func (f FeatureSet) OrganizationDeletionClosure() (*organizationpg.DeletionClosureService, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if f.state.features.organization.deletion == nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	return f.state.features.organization.deletion.closure, nil
}

// organizationDeletionComposedConsumers lists, in manifest order, every
// deletion consumer this graph installs: the organization, session,
// authorization and audit owners always, and each optional module when it is
// selected. It is fail-closed: a consumer whose reconciler is not wired yet
// stays in the manifest, so its deletions pend rather than close without it.
func organizationDeletionComposedConsumers(c StoreConfiguration, profiles referenceWorkflowProfiles) []string {
	installed := map[string]bool{"organization": true, "identity/session": true, "authorization": true, "audit": true}
	installed["identity/session/valkey"] = c.Session != nil && c.Session.Cache != nil
	installed["identity/apikey"] = c.APIKey != nil
	installed["identity/apikey/valkey"] = c.APIKey != nil && (c.APIKey.Valkey != nil || c.APIKey.OrganizationValkey != nil)
	installed["identity/impersonation"] = c.Impersonation != nil
	installed["identity/delivery"] = c.Delivery != nil
	installed["sso"] = ssoSelected(c)
	installed["scim"] = scimSelected(c)
	installed["scim/organization"] = installed["scim"]
	installed["oauth-server"] = c.OAuthWorkload != nil || c.OAuthDevice != nil || c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil || c.OAuthUserAPIKeyExchange != nil || c.OAuthOrganizationAPIKeyExchange != nil || oauthServerProfileSelected(profiles)
	installed["oauth-server/oidc"] = c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil || oidcProfileSelected(profiles)
	installed["authorization/valkey"] = c.SSOProviderDeletionAuthorizationCache != nil
	var out []string
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		if installed[consumer] {
			out = append(out, consumer)
		}
	}
	slices.Sort(out)
	return out
}

// OrganizationDeletionOAuth names whether a composition entry point adds the
// OAuth server, and with it the "oauth-server" and "oauth-server/oidc"
// deletion consumers, beyond what StoreConfiguration selects. Each
// ComposeStoresWith... entry point that adds it documents its value.
type OrganizationDeletionOAuth uint8

const (
	// OrganizationDeletionWithoutOAuthServer is ComposeStores and every entry
	// point that adds no OAuth server.
	OrganizationDeletionWithoutOAuthServer OrganizationDeletionOAuth = iota + 1
	// OrganizationDeletionOAuthServer is an entry point that adds the OAuth
	// server without OpenID Connect, such as OAuth session access.
	OrganizationDeletionOAuthServer
	// OrganizationDeletionOAuthServerOIDC is an entry point that adds the OAuth
	// server's OpenID Connect provider.
	OrganizationDeletionOAuthServerOIDC
)

// profiles returns a workflow profile that composes exactly what o names.
func (o OrganizationDeletionOAuth) profiles() (referenceWorkflowProfiles, bool) {
	switch o {
	case OrganizationDeletionWithoutOAuthServer:
		return referenceWorkflowProfiles{}, true
	case OrganizationDeletionOAuthServer:
		return referenceWorkflowProfiles{oauthServerDiscovery: true}, true
	case OrganizationDeletionOAuthServerOIDC:
		return referenceWorkflowProfiles{oidcEmail: true}, true
	}
	return referenceWorkflowProfiles{}, false
}

// OrganizationDeletionManifest returns the deletion consumer manifest a graph
// built from c by ComposeStores composes, at contract version 1: the value
// OrganizationDeletionConfiguration.Profile.Consumers must hold. For a
// ComposeStoresWith... entry point use OrganizationDeletionManifestFor with
// the OrganizationDeletionOAuth value it documents. It performs no IO.
func OrganizationDeletionManifest(c StoreConfiguration) []organization.DeletionConsumerContract {
	out, _ := OrganizationDeletionManifestFor(c, OrganizationDeletionWithoutOAuthServer)
	return out
}

// OrganizationDeletionManifestFor returns the deletion consumer manifest a
// graph built from c by an entry point with the given OrganizationDeletionOAuth
// value composes; composition refuses any other manifest. An unknown value is
// invalid input. It performs no IO.
func OrganizationDeletionManifestFor(c StoreConfiguration, oauth OrganizationDeletionOAuth) ([]organization.DeletionConsumerContract, error) {
	profiles, ok := oauth.profiles()
	if !ok {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_oauth"}
	}
	var out []organization.DeletionConsumerContract
	for _, consumer := range organizationDeletionComposedConsumers(c, profiles) {
		out = append(out, organization.NewDeletionConsumerContract(consumer, 1))
	}
	return out, nil
}

// OrganizationDeletionExternalConsumers returns, in manifest order, the
// composed consumers of a ComposeStores graph the reconciler does not run:
// exactly those that need an
// OrganizationDeletionClosureConfiguration.ExternalConsumerKeys entry.
func OrganizationDeletionExternalConsumers(c StoreConfiguration) []string {
	out, _ := OrganizationDeletionExternalConsumersFor(c, OrganizationDeletionWithoutOAuthServer)
	return out
}

// OrganizationDeletionExternalConsumersFor is OrganizationDeletionExternalConsumers
// for an entry point with the given OrganizationDeletionOAuth value. An
// unknown value is invalid input.
func OrganizationDeletionExternalConsumersFor(c StoreConfiguration, oauth OrganizationDeletionOAuth) ([]string, error) {
	profiles, ok := oauth.profiles()
	if !ok {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_oauth"}
	}
	composed := organizationDeletionComposedConsumers(c, profiles)
	reconciled := organizationDeletionReconciledConsumers(composed, c)
	return slices.DeleteFunc(composed, func(consumer string) bool { return slices.Contains(reconciled, consumer) }), nil
}

// oauthServerProfileSelected reports whether a workflow profile composes the
// OAuth server, for example the session-access compositions that require no
// OAuth StoreConfiguration field.
func oauthServerProfileSelected(p referenceWorkflowProfiles) bool {
	return p.oauthServerDiscovery || p.oauthResourceVerification != nil || p.oauthDynamicRegistration != nil || p.oauthSessionAccess != nil || p.oauthSessionAccessMembership != nil || oidcProfileSelected(p)
}

// oidcProfileSelected reports whether a workflow profile composes the OAuth
// server's OpenID Connect provider.
func oidcProfileSelected(p referenceWorkflowProfiles) bool {
	return p.oidcLogout != nil || p.oidcPairwise != nil || p.oidcEmail || p.oidcPublicEmail || p.oidcAuthorizationPrelogin != nil || p.oidcProfile != nil || p.oidcPhone ||
		p.oidcClientReads || p.oidcClientCreate != nil || p.oidcClientMutations != nil || p.oidcClientRotation || p.oidcAuthenticatedPublicClientRead ||
		p.oidcConsentReads || p.oidcConsentDelete || p.oidcConsentUpdate || p.oidcPublicSilent != 0 || p.oidcPublicFresh || p.oidcAccountSelection ||
		p.oidcSelectedImmediateFreshness || p.oidcSelectedMaximumAge || p.oidcPairwiseAccountSelection || p.oidcHumanExchangeClientNamespace != ""
}

// organizationDeletionProfileFields names the workflow profile fields the
// OAuth server mapping reads, for the test that keeps it exhaustive.
var organizationDeletionProfileFields = []string{"oidcLogout", "oidcPairwise", "oidcEmail", "oidcPublicEmail", "oidcAuthorizationPrelogin", "oidcProfile", "oidcPhone", "oidcClientReads", "oidcClientCreate", "oidcClientMutations", "oidcClientRotation", "oidcAuthenticatedPublicClientRead", "oauthServerDiscovery", "oauthResourceVerification", "oidcConsentReads", "oidcConsentDelete", "oidcConsentUpdate", "oidcPublicSilent", "oidcPublicFresh", "oidcAccountSelection", "oidcSelectedImmediateFreshness", "oidcSelectedMaximumAge", "oidcPairwiseAccountSelection", "oidcHumanExchangeClientNamespace", "oauthDynamicRegistration", "oauthSessionAccess", "oauthSessionAccessMembership"}

// ssoSelected reports whether c selects any SSO module: every StoreConfiguration
// field that composes the SSO owner, listed exactly.
func ssoSelected(c StoreConfiguration) bool {
	return c.SSOProviderDeletionAuthorizationCacheHistory ||
		c.SSOProviderDeletionAuthorizationCache != nil ||
		c.SSOProviderDeletionSessionCacheHistory ||
		c.SSOProviderDeletionSessionCache != nil ||
		c.EnterpriseOIDC != nil ||
		c.HTTPEnterpriseOIDC != nil ||
		c.EnterpriseOAuth2 != nil ||
		c.HTTPEnterpriseOAuth2 != nil ||
		c.EnterpriseSAML != nil ||
		c.HTTPEnterpriseSAML != nil ||
		c.SSOProviderUpdate != nil ||
		c.SSODomainVerification != nil ||
		c.HTTPSSODomainVerification != nil ||
		c.HTTPSSOProviderUpdate != nil ||
		c.SSOProviderCredentials != nil ||
		c.HTTPSSOProviderCredentials != nil ||
		c.SSOProviderDeletion != nil ||
		c.SSOProviderDeletionAudit != nil ||
		c.SSOProviderDeletionOIDCCredential != nil ||
		c.SSOProviderDeletionFinalization != nil ||
		c.SSOProviderDeletionFinalizationHistory ||
		c.SSOProviderDeletionOrganization != nil ||
		c.SSOProviderDeletionSCIM != nil ||
		c.SSOProviderDeletionSCIMOrganization != nil ||
		c.SSOProviderDeletionAuthorization != nil ||
		c.HTTPSSOProviderDeletion != nil ||
		c.SSOProviderEnable != nil ||
		c.HTTPSSOProviderEnable != nil ||
		c.SSOProviderRegisterOIDC != nil ||
		c.HTTPSSOProviderRegisterOIDC != nil ||
		c.SSOProviderRegisterOAuth != nil ||
		c.HTTPSSOProviderRegisterOAuth != nil ||
		c.SSOProviderRegisterSAML != nil ||
		c.HTTPSSOProviderRegisterSAML != nil ||
		c.SSOProviderDisable != nil ||
		c.HTTPSSOProviderDisable != nil ||
		c.SSOEnforcementUpdate != nil ||
		c.HTTPSSOEnforcementUpdate != nil ||
		c.SSOBreakGlassIssue != nil ||
		c.HTTPSSOBreakGlassIssue != nil ||
		c.SSOBreakGlassConsume != nil ||
		c.HTTPSSOBreakGlassConsume != nil ||
		c.SSOProviderInventory != nil ||
		c.HTTPSSOProviderInventory != nil
}

// scimSelected reports whether c selects any SCIM module: every
// StoreConfiguration field that composes the SCIM owner, listed exactly.
func scimSelected(c StoreConfiguration) bool {
	return c.SCIMBulk != nil ||
		c.SCIMDeletionHistory != 0 ||
		c.SCIMConnectionDeletionFinalization != nil ||
		c.HTTPManagedSCIMRead != nil ||
		c.HTTPManagedSCIMCreate != nil ||
		c.HTTPManagedSCIMConnectionReconcile != nil ||
		c.HTTPManagedSCIMUsersList != nil ||
		c.HTTPManagedSCIMUsersGet != nil ||
		c.HTTPManagedSCIMUsersCreate != nil ||
		c.HTTPManagedSCIMUsersDelete != nil ||
		c.HTTPManagedSCIMUsersPatch != nil ||
		c.HTTPManagedSCIMUsersReplace != nil ||
		c.HTTPManagedSCIMUsersSearch != nil ||
		c.HTTPManagedSCIMGroupsRead != nil ||
		c.HTTPManagedSCIMDiscovery ||
		c.HTTPManagedSCIMServiceProviderConfig ||
		c.HTTPManagedSCIMGroupsSearch != nil ||
		c.HTTPManagedSCIMRootSearch != nil ||
		c.HTTPManagedSCIMGroupsCreate != nil ||
		c.HTTPManagedSCIMGroupsReplace != nil ||
		c.HTTPManagedSCIMGroupsPatch != nil ||
		c.HTTPManagedSCIMGroupsDelete != nil ||
		c.HTTPManagedSCIMGroupBulk != nil ||
		c.HTTPManagedSCIMGroupAndUserDeleteBulk != nil ||
		c.HTTPManagedSCIMBulk != nil ||
		c.HTTPManagedSCIMBulkWithUserReplace != nil ||
		c.HTTPManagedSCIMBulkWithUserMutations != nil
}

// organizationDeletionModuleFields names the fields ssoSelected and
// scimSelected read, for the test that keeps them exhaustive.
var organizationDeletionModuleFields = map[string][]string{
	"sso":  {"SSOProviderDeletionAuthorizationCacheHistory", "SSOProviderDeletionAuthorizationCache", "SSOProviderDeletionSessionCacheHistory", "SSOProviderDeletionSessionCache", "EnterpriseOIDC", "HTTPEnterpriseOIDC", "EnterpriseOAuth2", "HTTPEnterpriseOAuth2", "EnterpriseSAML", "HTTPEnterpriseSAML", "SSOProviderUpdate", "SSODomainVerification", "HTTPSSODomainVerification", "HTTPSSOProviderUpdate", "SSOProviderCredentials", "HTTPSSOProviderCredentials", "SSOProviderDeletion", "SSOProviderDeletionAudit", "SSOProviderDeletionOIDCCredential", "SSOProviderDeletionFinalization", "SSOProviderDeletionFinalizationHistory", "SSOProviderDeletionOrganization", "SSOProviderDeletionSCIM", "SSOProviderDeletionSCIMOrganization", "SSOProviderDeletionAuthorization", "HTTPSSOProviderDeletion", "SSOProviderEnable", "HTTPSSOProviderEnable", "SSOProviderRegisterOIDC", "HTTPSSOProviderRegisterOIDC", "SSOProviderRegisterOAuth", "HTTPSSOProviderRegisterOAuth", "SSOProviderRegisterSAML", "HTTPSSOProviderRegisterSAML", "SSOProviderDisable", "HTTPSSOProviderDisable", "SSOEnforcementUpdate", "HTTPSSOEnforcementUpdate", "SSOBreakGlassIssue", "HTTPSSOBreakGlassIssue", "SSOBreakGlassConsume", "HTTPSSOBreakGlassConsume", "SSOProviderInventory", "HTTPSSOProviderInventory"},
	"scim": {"SCIMBulk", "SCIMDeletionHistory", "SCIMConnectionDeletionFinalization", "HTTPManagedSCIMRead", "HTTPManagedSCIMCreate", "HTTPManagedSCIMConnectionReconcile", "HTTPManagedSCIMUsersList", "HTTPManagedSCIMUsersGet", "HTTPManagedSCIMUsersCreate", "HTTPManagedSCIMUsersDelete", "HTTPManagedSCIMUsersPatch", "HTTPManagedSCIMUsersReplace", "HTTPManagedSCIMUsersSearch", "HTTPManagedSCIMGroupsRead", "HTTPManagedSCIMDiscovery", "HTTPManagedSCIMServiceProviderConfig", "HTTPManagedSCIMGroupsSearch", "HTTPManagedSCIMRootSearch", "HTTPManagedSCIMGroupsCreate", "HTTPManagedSCIMGroupsReplace", "HTTPManagedSCIMGroupsPatch", "HTTPManagedSCIMGroupsDelete", "HTTPManagedSCIMGroupBulk", "HTTPManagedSCIMGroupAndUserDeleteBulk", "HTTPManagedSCIMBulk", "HTTPManagedSCIMBulkWithUserReplace", "HTTPManagedSCIMBulkWithUserMutations"},
}

// organizationDeletionReconciledConsumers lists the composed consumers whose
// acknowledgement ReconcileOrganizationDeletion produces: the organization,
// the session store and its cache, API keys and their cache, authorization
// and its cache, the OAuth server and its OpenID Connect provider, delivery,
// impersonation, the SCIM connection observers, and audit,
// which the closure applies itself. Each is reconciled whenever it is
// composed; the rest stay pending until their consumer is wired.
func organizationDeletionReconciledConsumers(composed []string, c StoreConfiguration) []string {
	wired := map[string]bool{"organization": true, "identity/session": true, "identity/session/valkey": true, "identity/apikey": true, "identity/apikey/valkey": true,
		"authorization": true, "authorization/valkey": true, "audit": true, "oauth-server": true, "oauth-server/oidc": true, "identity/delivery": true, "identity/impersonation": true, "scim": true, "scim/organization": true, "sso": true}
	return slices.DeleteFunc(slices.Clone(composed), func(consumer string) bool { return !wired[consumer] })
}

// OrganizationDeletionComposedConsumers returns, in manifest order, every
// deletion consumer this graph installs: exactly the manifest each admitted
// deletion freezes.
func (f FeatureSet) OrganizationDeletionComposedConsumers() ([]string, error) {
	d, err := f.organizationDeletion()
	if err != nil {
		return nil, err
	}
	return slices.Clone(d.composed), nil
}

// OrganizationDeletionReconciledConsumers returns the composed consumers whose
// acknowledgement ReconcileOrganizationDeletion produces. A deletion closes
// only once every other composed consumer has acknowledged by other means;
// until then it pends.
func (f FeatureSet) OrganizationDeletionReconciledConsumers() ([]string, error) {
	d, err := f.organizationDeletion()
	if err != nil {
		return nil, err
	}
	return slices.Clone(d.reconciled), nil
}

func (f FeatureSet) organizationDeletion() (*organizationDeletionState, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if f.state.features.organization.deletion == nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	return f.state.features.organization.deletion, nil
}

// OrganizationDeletionReconcileRequest selects one admitted deletion.
type OrganizationDeletionReconcileRequest struct {
	OrganizationID organization.ID
	CascadeID      organization.CascadeID
	Generation     uint64
	CorrelationID  string
}

// ReconcileOrganizationDeletion runs every reconciled consumer of one
// admitted deletion that has not acknowledged yet, each in its own
// transaction with its acknowledgement, records the organization's own
// acknowledgement, and closes the deletion. It returns the closure status:
// deletion-pending while any composed consumer is incomplete. It is
// idempotent and adds no acknowledgement on a retry; a worker or Go caller
// retries it. No HTTP route reaches it.
func (f FeatureSet) ReconcileOrganizationDeletion(ctx context.Context, r OrganizationDeletionReconcileRequest) (organization.LifecycleCascadeStatus, error) {
	d, err := f.organizationDeletion()
	if err != nil {
		return 0, err
	}
	if ctx == nil {
		return 0, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	profile, event, err := d.closure.AdmissionEvent(ctx, d.tenant, r.OrganizationID, r.CascadeID, r.Generation)
	switch {
	case errors.Is(err, organization.ErrConflict):
		// Not pending: Close reports the existing closure or refuses.
	case err != nil:
		return 0, err
	default:
		if err = d.reconcileConsumers(ctx, f, r, profile, event); err != nil {
			return 0, err
		}
		if err = d.closure.AcknowledgeOrganization(ctx, d.tenant, r.OrganizationID, r.CascadeID, r.Generation, d.key); err != nil && !errors.Is(err, organization.ErrConflict) {
			return 0, err
		}
	}
	got, err := d.closure.Close(ctx, organizationpg.DeletionCloseRequest{TenantID: d.tenant, OrganizationID: r.OrganizationID, CascadeID: r.CascadeID, Generation: r.Generation, CorrelationID: r.CorrelationID})
	return got.Status, err
}

// maximumSessionPasses bounds one reconcile's session revocation passes.
const maximumSessionPasses = 1024

func (d *organizationDeletionState) reconcileConsumers(ctx context.Context, f FeatureSet, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string) error {
	done, err := d.closure.SettledConsumers(ctx, d.tenant, r.OrganizationID, r.CascadeID, r.Generation)
	if err != nil {
		return err
	}
	acknowledged := func(consumer string) bool { return slices.Contains(done, consumer) }
	record := func(ack identity.LifecycleAcknowledgementV1) error {
		return pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error { return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, ack) })
	}
	// The session consumer revokes in bounded passes; a pass with nothing left
	// seals its acknowledgement, recorded in that pass's transaction unless it
	// was recorded before. Its sealed value carries the epoch the cache
	// consumer cites.
	scope := sessionpg.OrganizationDeletionScope{TenantID: d.tenant, OrganizationID: string(r.OrganizationID), CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, ContractVersion: 1, EventProfile: profile, EventID: event}
	var sessionAck identity.LifecycleAcknowledgementV1
	for pass := 0; !sessionAck.Valid(); pass++ {
		if pass == maximumSessionPasses {
			return nil
		}
		if err = pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
			got, err := d.sessions.Apply(ctx, tx, scope)
			if err != nil || got.Remaining {
				return err
			}
			sessionAck = got.Acknowledgement
			if acknowledged("identity/session") {
				return nil
			}
			return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, got.Acknowledgement)
		}); err != nil {
			return err
		}
	}
	if d.cache != nil && !acknowledged("identity/session/valkey") {
		ack, err := d.cache.Apply(ctx, sessionvalkey.OrganizationDeletionCacheScope{TenantID: d.tenant, ContractVersion: 1, SessionAcknowledgement: sessionAck}, func(ctx context.Context, after string) ([]string, error) {
			return d.sessions.RevokedSessions(ctx, scope, after, d.keys.SessionBatchLimit)
		})
		if err != nil {
			return err
		}
		if err = record(ack); err != nil {
			return err
		}
	}
	if err = d.reconcileAuthorization(ctx, f, r, acknowledged); err != nil {
		return err
	}
	if err = d.reconcileOAuth(ctx, r, profile, event, acknowledged); err != nil {
		return err
	}
	if err = d.reconcileDelivery(ctx, r, profile, event, acknowledged); err != nil {
		return err
	}
	if slices.Contains(d.reconciled, "identity/impersonation") && !acknowledged("identity/impersonation") {
		if err = d.acknowledgeImpersonation(ctx, r, profile, event); err != nil {
			return err
		}
	}
	if err = d.reconcileSSO(ctx, f, r, profile, event, acknowledged); err != nil {
		return err
	}
	if err = d.reconcileSCIM(ctx, f, r, profile, event, acknowledged); err != nil {
		return err
	}
	if !slices.Contains(d.reconciled, "identity/apikey") {
		return nil
	}
	keys := f.state.features.apiKey
	if keys == nil {
		return identity.UnavailableError{}
	}
	if !keys.organization {
		return d.acknowledgeNoOrganizationKeys(ctx, r, profile, event, acknowledged)
	}
	if keys.archive == nil {
		return identity.UnavailableError{}
	}
	consumer, err := apikeypg.NewOrganizationDeletionAPIKeyConsumer(keys.archive, d.keys.APIKeyEvidenceKey)
	if err != nil {
		return identity.UnavailableError{}
	}
	keyScope := apikeypg.OrganizationDeletionScope{TenantID: d.tenant, OrganizationID: apikey.OrganizationID(r.OrganizationID), CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, ContractVersion: 1, EventProfile: profile, EventID: event}
	if _, err = consumer.Drain(ctx, keyScope); err != nil {
		return err
	}
	var keyAck identity.LifecycleAcknowledgementV1
	if err = pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
		got, err := consumer.Apply(ctx, tx, keyScope)
		if err != nil || got.Remaining {
			return err
		}
		keyAck = got.Acknowledgement
		if acknowledged("identity/apikey") {
			return nil
		}
		return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, got.Acknowledgement)
	}); err != nil || !keyAck.Valid() {
		return err
	}
	if slices.Contains(d.reconciled, "identity/apikey/valkey") && !acknowledged("identity/apikey/valkey") {
		ack, err := apikeyvalkey.AcknowledgeOrganizationDeletion(apikeyvalkey.OrganizationDeletionCacheScope{ContractVersion: 1, APIKeyAcknowledgement: keyAck}, d.keys.APIKeyCacheEvidenceKey, time.Now())
		if err != nil {
			return identity.UnavailableError{}
		}
		return record(ack)
	}
	return nil
}

// deletionPorts keeps an unselected deletion owner a nil interface, so the
// HTTP feature refuses a route without its native owner.
func deletionPorts(s *organizationDeletionState) interface {
	organizationhttp.DeletionPlanner
	organizationhttp.Deleter
} {
	if s == nil {
		return nil
	}
	return s
}

func deletionCascadeKey(s *organizationDeletionState) [32]byte {
	if s == nil {
		return [32]byte{}
	}
	return s.cascadeKey
}

// OrganizationDeletionSessionMigrationNamespace is the native-only history of
// the session index the organization deletion session consumer reads.
const OrganizationDeletionSessionMigrationNamespace = "identity_session_organization_deletion_order"

// OrganizationDeletionSessionMigrationSource returns the concurrent session
// index migration organization deletion requires. Apply it with the native
// runner under OrganizationDeletionSessionMigrationNamespace, outside any
// transaction, before readiness.
//
// Deletion graphs also install the organization credential-authority history.
// An organization archived before that history existed keeps credential
// version 1, which the session consumer refuses as a checkpoint, so the
// reconciler reports its deletion unavailable on every run.
func (s StoreSet) OrganizationDeletionSessionMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.organization == nil || f.organization.deletion == nil || f.organization.deletion.sessionSchema == "" {
		return nil, identity.UnavailableError{}
	}
	return sessionpg.OrganizationDeletionSessionIndexMigrationSource{Schema: f.organization.deletion.sessionSchema, Version: 1}, nil
}

func (s StoreSet) organizationDeletionSessionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	schema := s.state.features.organization.deletion.sessionSchema
	index, err := (sessionpg.OrganizationDeletionSessionIndexMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: OrganizationDeletionSessionMigrationNamespace, history: index,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"session_selected_organization_order"}}},
	}), nil
}

// maximumAuthorizationPasses bounds one reconcile's grant removal passes.
const maximumAuthorizationPasses = 1024

// reconcileAuthorization removes the deleted organization's grants in bounded
// passes until the authorization consumer acknowledges, then advances the
// composed authorization cache. The cache fence is passed the one provider
// role projection this graph composes; it covers exactly its scoped
// organization and reports any other organization not applicable.
func (d *organizationDeletionState) reconcileAuthorization(ctx context.Context, f FeatureSet, r OrganizationDeletionReconcileRequest, acknowledged func(string) bool) error {
	if !acknowledged("authorization") {
		for pass := 0; ; pass++ {
			if pass == maximumAuthorizationPasses {
				return nil
			}
			remaining, err := d.closure.AcknowledgeAuthorization(ctx, d.tenant, r.OrganizationID, r.CascadeID, r.Generation, d.keys.AuthorizationEvidenceKey, d.keys.AuthorizationBatchLimit)
			if err != nil {
				return err
			}
			if !remaining {
				break
			}
		}
	}
	if !slices.Contains(d.composed, "authorization/valkey") || acknowledged("authorization/valkey") {
		return nil
	}
	projection, err := organizationDeletionProjection(f)
	if err != nil {
		return err
	}
	return d.closure.AcknowledgeAuthorizationCache(ctx, d.tenant, r.OrganizationID, r.CascadeID, r.Generation, d.keys.AuthorizationCacheEvidenceKey, projection)
}

// organizationDeletionProjection returns the provider role projection the
// composed authorization cache consumer fences.
func organizationDeletionProjection(f FeatureSet) (*organizationpg.Repository, error) {
	selected := f.state.features.ssoProviderDeletionAuthorizationCache
	if selected == nil || selected.owner == nil || selected.owner.owner == nil || selected.owner.owner.owner == nil || selected.owner.owner.owner.provider.Organizations == nil {
		return nil, identity.UnavailableError{}
	}
	return selected.owner.owner.owner.provider.Organizations, nil
}

// acknowledgeNoOrganizationKeys settles the API-key consumers of a graph that
// selects no organization-owned keys: keys belong to a user or to an
// organization, so none can belong to this one. The check runs in the
// transaction that records the acknowledgements; an organization key found
// anyway is a configuration fault, and the consumers stay pending.
// The organization_id column is the sole store of key ownership: the
// organization migration adds it with CHECK((user_id IS NULL) <> (organization_id IS NULL)).
func (d *organizationDeletionState) acknowledgeNoOrganizationKeys(ctx context.Context, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string, acknowledged func(string) bool) error {
	consumers := []struct {
		id  string
		key identity.LifecycleAcknowledgementEvidenceKey
	}{{"identity/apikey", d.keys.APIKeyEvidenceKey}}
	if slices.Contains(d.reconciled, "identity/apikey/valkey") {
		consumers = append(consumers, struct {
			id  string
			key identity.LifecycleAcknowledgementEvidenceKey
		}{"identity/apikey/valkey", d.keys.APIKeyCacheEvidenceKey})
	}
	consumers = slices.DeleteFunc(consumers, func(c struct {
		id  string
		key identity.LifecycleAcknowledgementEvidenceKey
	}) bool {
		return acknowledged(c.id)
	})
	if len(consumers) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
		var owned bool
		var version *string
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass('identity_api_keys.keys') AND attname='organization_id' AND NOT attisdropped),
 (SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='archived' FOR SHARE)`, string(d.tenant), string(r.OrganizationID)).Scan(&owned, &version)
		if err != nil {
			return err
		}
		if owned {
			var found bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_api_keys.keys WHERE tenant_id=$1 AND organization_id=$2)`, string(d.tenant), string(r.OrganizationID)).Scan(&found); err != nil {
				return err
			}
			if found {
				return identity.UnavailableError{}
			}
		}
		// Closed or no longer archived: Close answers instead.
		if version == nil {
			return nil
		}
		checkpoint, err := strconv.ParseUint(*version, 10, 64)
		if err != nil || checkpoint == 0 {
			return identity.UnavailableError{}
		}
		for _, consumer := range consumers {
			ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, ConsumerID: consumer.id, ContractVersion: 1,
				EventProfile: profile, EventID: event, EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint,
				Status: identity.LifecycleAcknowledgementNotApplicable, OccurredAtMicroseconds: time.Now().UnixMicro()}, consumer.key)
			if err != nil {
				return identity.UnavailableError{}
			}
			if err = d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, ack); err != nil {
				return err
			}
		}
		return nil
	})
}

// acknowledgeImpersonation settles the impersonation consumer not applicable.
// Impersonation is user-to-user within a tenant: grants and activations carry
// no organization, and ValidateUse refuses every derived use of an identity,
// organization or auth namespace permission, case-insensitively
// (permittedDerivedAction), so no impersonation can exercise authority over
// the deleted organization. Sessions it selected are revoked by the session
// consumer. Grant rows are kept forever, so nothing in them is a reason to
// stay pending.
func (d *organizationDeletionState) acknowledgeImpersonation(ctx context.Context, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string) error {
	return pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
		return acknowledgeImpersonationIn(ctx, tx, d.tenant, r, profile, event, d.keys.ImpersonationEvidenceKey, func(ack identity.LifecycleAcknowledgementV1) error {
			return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, ack)
		})
	})
}

// acknowledgeImpersonationIn seals the impersonation consumer in tx at the
// archived organization version and hands the acknowledgement to record,
// which must commit it in tx.
func acknowledgeImpersonationIn(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string, key identity.LifecycleAcknowledgementEvidenceKey, record func(identity.LifecycleAcknowledgementV1) error) error {
	var version *string
	err := tx.QueryRow(ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='archived' FOR SHARE`, string(tenant), string(r.OrganizationID)).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// Closed or no longer archived: Close answers instead.
	if version == nil {
		return nil
	}
	checkpoint, err := strconv.ParseUint(*version, 10, 64)
	if err != nil || checkpoint == 0 {
		return identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, ConsumerID: "identity/impersonation", ContractVersion: 1,
		EventProfile: profile, EventID: event, EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint,
		Status: identity.LifecycleAcknowledgementNotApplicable, OccurredAtMicroseconds: time.Now().UnixMicro()}, key)
	if err != nil {
		return identity.UnavailableError{}
	}
	return record(ack)
}
