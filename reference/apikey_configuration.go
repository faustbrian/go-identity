package reference

import (
	"context"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-postgres"
)

// APIKeyConfiguration selects native password-bearer key management,
// independently of HTTP. User ownership is the default; organization ownership
// requires the explicit selected native owner. Modern issuance remains mandatory; legacy digest
// import and verification require explicit selection. Current session/profile,
// policy, coordinator,
// request-key and risk-evaluator ownership are derived from this graph; callers
// supply no replacement authority or domain store. Counters must select the
// same protected policy/version and schema, with lockout enforcement. Pepper,
// envelope and risk key history must be retained for original pending commands.
// Construction copies custody; MaximumDuration is positive and at most5s.
type APIKeyConfiguration struct {
	// Usage selects bounded native successful-use observation and current
	// owner Get/List LastUsedAt. Nil preserves the original no-usage profile.
	// The native owner copies this policy; positive cache hits remain native-first.
	Usage *apikey.UsageObserver
	// LegacyAdministrativeRevocation separately selects trusted administrator
	// revocation of this configured verify-only imported USER profile.
	// Ordinary RevokeForUser remains modern-only; LegacyConfiguration is required.
	LegacyAdministrativeRevocation bool
	// Deletion selects the exact native pending USER-key revocation checkpoint.
	// It mounts no human mutation route or account terminalizer.
	Deletion *apikeypg.DeletionConfig
	// QuotaReduction selects the native modern USER capacity-reduction profile
	// and its existing owned quota migration. It requires finite quota and no
	// legacy or organization composition. Modern USER positive metadata remains
	// native-first and cannot supply quota authority. Default stays unchanged.
	QuotaReduction bool
	// Valkey selects a modern USER positive projection for exactly one tenant.
	// Nil retains native verification. Transport is acquired only by Initialize.
	Valkey *APIKeyValkeyConfiguration
	// OrganizationValkey independently selects modern organization metadata.
	// OrganizationOwned is required; selecting Valkey at the same time is invalid.
	OrganizationValkey *APIKeyOrganizationValkeyConfiguration
	// MetadataPaging selects the native additive owner paging indexes. Exact-key
	// Get needs no extra schema; selected HTTP List requires this explicit choice.
	MetadataPaging bool
	// OrganizationOwned selects the actual organization repository and its
	// independent credential epoch. Organization must also be configured.
	OrganizationOwned    bool
	Configuration        apikey.Configuration
	MaximumDuration      time.Duration
	PolicyID             string
	Pepper               apikey.Pepper
	Counters             riskpg.Config
	RiskConfigurationID  string
	RiskKeys             []risk.EvidenceKey
	ActiveEnvelopeKeyID  string
	RetainedEnvelopeKeys map[string][]byte
	// OrganizationArchive selects durable revocation of an organization's keys
	// once its credential epoch advanced (archive): the native archive revoker,
	// driven after each committed archive and recovered by
	// FeatureSet.ReconcileAPIKeyOrganizationArchives. It requires
	// OrganizationOwned and adds its own migration history.
	OrganizationArchive *APIKeyOrganizationArchiveConfiguration
	// PermissionNarrowing selects the scheduled sweep that narrows stored key
	// grants to current permission policy: WorkerSet.NarrowAPIKeyPermissions
	// runs one page. It covers user keys and, with OrganizationOwned,
	// organization keys.
	PermissionNarrowing *APIKeyPermissionNarrowingConfiguration
	// RetainedRevision selects one older modern revision of Configuration that
	// stays verify-only or deprecated until its absolute cutoff, beneath the
	// current configuration row. Nil preserves single-revision storage. It adds
	// its own migration history; adopt each tenant still at the retained revision
	// with FeatureSet.AdoptAPIKeyConfigurationRevision before Initialize. With
	// Valkey its keys pass through to the primary and are never cached; it
	// cannot be combined with organization Valkey projections.
	RetainedRevision *apikeypg.RetainedRevisionConfig
	// CommandEvidenceRetention selects aging of command and
	// verification-attempt evidence, purged by
	// FeatureSet.PurgeAPIKeyCommandEvidence. It adds the native-only
	// APIKeyCommandEvidenceMigrationNamespace history; apply it with the
	// native runner after Reference's plan, before Initialize. False keeps
	// every evidence row.
	CommandEvidenceRetention bool
	// LegacyConfiguration independently selects one verify-only SHA-256 profile.
	// Zero preserves modern-only storage, startup and operation selection.
	LegacyConfiguration apikey.Configuration
	// ValidateCanonicalKeyID is required only with LegacyConfiguration. It must
	// honor cancellation, preserve existing canonical IDs and be concurrency-safe.
	// It supplies identifier policy, never owner or import-source authority.
	ValidateCanonicalKeyID func(context.Context, apikey.KeyID) error
}

// APIKeyOrganizationArchiveConfiguration selects the archive revoker's trusted
// service actor. Its scope must be provisioned and allowed
// identity.apikey.organization-archive-revoke on resource organization.
type APIKeyOrganizationArchiveConfiguration struct {
	ActorID                identity.ActorID
	ActorPolicyNamespace   string
	RetentionPolicyVersion uint64
	BatchSize              uint16
}

// APIKeyPermissionNarrowingConfiguration selects the sweep's maintenance
// service actor. Provision its authority scope; application policy must allow
// it identity.apikey.update on each owner, and it gains nothing more.
type APIKeyPermissionNarrowingConfiguration struct {
	ActorID              identity.ActorID
	ActorPolicyNamespace string
}

type apiKeyState struct {
	legacyAdministrator *apikeypg.LegacyAdministrativeRevoker
	deletion            *apikeypg.DeletionContributor
	quotaReduction      bool
	usage               bool
	retained            bool
	commandEvidence     bool
	archive             *apikeypg.OrganizationArchiveRevoker
	narrowing           *apikeypg.PermissionNarrowingSweeper
	native              *apikeypg.Service
	selfOnly            *apikeypg.Service
	configuration       apikey.Configuration
	maximum             time.Duration
	legacy              bool
	organization        bool
	metadataPaging      bool
	valkey              *apiKeyValkeyState
}

func (f *featureState) apiKeyStorage() *apiKeyState {
	if f == nil {
		return nil
	}
	if f.apiKey != nil {
		return f.apiKey
	}
	if f.apiKeyDeleteExpired != nil {
		return f.apiKeyDeleteExpired.keys
	}
	return nil
}

func composeAPIKey(c StoreConfiguration, pool *postgres.Pool, sessions *sessionState, organizations *organizationState, policy risk.Policy, evaluation risk.Evaluator) (*apiKeyState, error) {
	if c.APIKey == nil {
		return nil, nil
	}
	if c.PasswordSignin != nil && c.PasswordSignin.MFA != nil {
		return nil, identity.InvalidInputError{Field: "reference_api_key"}
	}
	return composeAPIKeyStorage(c, *c.APIKey, pool, sessions, organizations, policy, evaluation)
}

func composeAPIKeyStorage(c StoreConfiguration, n APIKeyConfiguration, pool *postgres.Pool, sessions *sessionState, organizations *organizationState, policy risk.Policy, evaluation risk.Evaluator) (*apiKeyState, error) {
	invalid := identity.InvalidInputError{Field: "reference_api_key"}
	if n.QuotaReduction && (n.Configuration.Spec().Quota != apikey.QuotaTokenBucket || n.OrganizationValkey != nil || n.OrganizationOwned || n.LegacyConfiguration != (apikey.Configuration{})) {
		return nil, invalid
	}
	if n.RetainedRevision != nil && n.OrganizationValkey != nil {
		return nil, invalid
	}
	if n.OrganizationArchive != nil && (!n.OrganizationOwned || organizations == nil || organizations.retirement == nil) {
		return nil, identity.InvalidInputError{Field: "reference_api_key_organization_archive"}
	}
	if n.OrganizationOwned && (organizations == nil || organizations.repository == nil) {
		return nil, identity.InvalidInputError{Field: "reference_api_key_organization"}
	}
	if c.OTP == nil || c.Session == nil || c.PasswordSignin == nil || sessions == nil || n.Counters.Schema != c.Velocity.Schema || n.Counters.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion || n.Counters.CommandCounters == nil || !n.Counters.EnforceLockouts {
		return nil, invalid
	}
	selection, err := sessionAdmissionSelection(c)
	if err != nil || selection.Verified == nil {
		return nil, invalid
	}
	probe, _ := session.ParseToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	lookup := make(map[uint32]session.DigestKey, len(c.Session.Native.Validation.LookupKeys))
	for _, key := range c.Session.Native.Validation.LookupKeys {
		digest, err := probe.Digest(key, "validation")
		if err != nil {
			return nil, invalid
		}
		if _, exists := lookup[digest.KeyVersion]; exists {
			return nil, invalid
		}
		lookup[digest.KeyVersion] = key
	}
	counters, err := riskpg.NewRepository(n.Counters)
	if err != nil {
		return nil, invalid
	}
	query := c.OTP.RequestKeys.Policy
	query.Clock = clock.System{}
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	nativeConfig := apikeypg.ServiceConfig{Configuration: n.Configuration, LegacyConfiguration: n.LegacyConfiguration, ValidateCanonicalKeyID: n.ValidateCanonicalKeyID, Clock: clock.System{}, MaximumDuration: n.MaximumDuration, Sessions: sessions.reader, Session: c.Session.Native.Execution.Repository, Profile: *selection.Verified, LookupKeys: lookup, Authorization: query.Authorization, PolicyID: n.PolicyID, PolicyVersion: query.PolicyVersion, Pepper: n.Pepper, Counters: counters, Risk: risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: n.RiskConfigurationID, Keys: n.RiskKeys}, CounterPolicy: policy, Coordinator: coordinator, RequestKeys: c.OTP.RequestKeys, ActiveEnvelopeKeyID: n.ActiveEnvelopeKeyID, RetainedEnvelopeKeys: n.RetainedEnvelopeKeys}
	nativeConfig.Usage = n.Usage
	if n.RetainedRevision != nil {
		retained := *n.RetainedRevision
		nativeConfig.RetainedRevision = &retained
	}
	selfOnly, err := apikeypg.NewService(pool, nativeConfig)
	if err != nil {
		return nil, invalid
	}
	native := selfOnly
	if n.OrganizationOwned {
		native, err = apikeypg.NewOrganizationService(pool, nativeConfig, organizations.repository.CredentialAuthority())
		if err != nil {
			return nil, invalid
		}
	}
	projection, err := composeAPIKeyValkey(c, n, native, nativeConfig.Clock)
	if err != nil {
		return nil, err
	}
	var legacyAdministrator *apikeypg.LegacyAdministrativeRevoker
	if n.LegacyAdministrativeRevocation {
		legacyAdministrator, err = apikeypg.NewLegacyAdministrativeRevoker(selfOnly)
		if err != nil {
			return nil, invalid
		}
	}
	var deletion *apikeypg.DeletionContributor
	if n.Deletion != nil {
		tenants := c.Velocity.Tenants
		if c.DurableAdmission != nil {
			tenants = c.DurableAdmission.Tenants
		}
		if !slices.Contains(tenants, string(n.Deletion.TenantID)) {
			return nil, invalid
		}
		deletion, err = apikeypg.NewDeletionContributor(native, *n.Deletion)
		if err != nil {
			return nil, invalid
		}
	}
	var narrowing *apikeypg.PermissionNarrowingSweeper
	if n.PermissionNarrowing != nil {
		// Legacy keys are never swept: refuse rather than leave them
		// unconverged. Retained keys are swept under their own revision.
		if n.LegacyConfiguration != (apikey.Configuration{}) {
			return nil, identity.InvalidInputError{Field: "reference_api_key_permission_narrowing"}
		}
		tenants := c.Velocity.Tenants
		if c.DurableAdmission != nil {
			tenants = c.DurableAdmission.Tenants
		}
		if len(tenants) != 1 {
			return nil, identity.InvalidInputError{Field: "reference_api_key_permission_narrowing"}
		}
		var organizationKeys *apikeypg.Service
		if n.OrganizationOwned {
			organizationKeys = native
		}
		narrowing, err = apikeypg.NewPermissionNarrowingSweeper(selfOnly, organizationKeys, apikeypg.PermissionNarrowingConfig{TenantID: identity.TenantID(tenants[0]), ActorID: n.PermissionNarrowing.ActorID, ActorPolicyNamespace: n.PermissionNarrowing.ActorPolicyNamespace})
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_api_key_permission_narrowing"}
		}
	}
	var archive *apikeypg.OrganizationArchiveRevoker
	if n.OrganizationArchive != nil {
		tenants := c.Velocity.Tenants
		if c.DurableAdmission != nil {
			tenants = c.DurableAdmission.Tenants
		}
		if len(tenants) != 1 {
			return nil, identity.InvalidInputError{Field: "reference_api_key_organization_archive"}
		}
		a := n.OrganizationArchive
		archive, err = apikeypg.NewOrganizationArchiveRevoker(native, organizations.repository.CredentialAuthority(), apikeypg.OrganizationArchiveConfig{TenantID: identity.TenantID(tenants[0]), ActorID: a.ActorID, ActorPolicyNamespace: a.ActorPolicyNamespace, RetentionPolicyVersion: a.RetentionPolicyVersion, BatchSize: a.BatchSize})
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_api_key_organization_archive"}
		}
		organizations.retirement.bind(archive)
	} else if n.OrganizationOwned && c.Organization != nil && c.Organization.Deletion != nil && c.Organization.Deletion.Closure.APIKeyRevoker != nil {
		// Without archive revocation, organization deletion still revokes the
		// organization's keys through its own revoker actor. No archive
		// observer drives it; only the deletion reconciler does.
		tenants := c.Velocity.Tenants
		if c.DurableAdmission != nil {
			tenants = c.DurableAdmission.Tenants
		}
		r := c.Organization.Deletion.Closure.APIKeyRevoker
		if len(tenants) != 1 {
			return nil, identity.InvalidInputError{Field: "reference_organization_deletion_api_key_revoker"}
		}
		archive, err = apikeypg.NewOrganizationArchiveRevoker(native, organizations.repository.CredentialAuthority(), apikeypg.OrganizationArchiveConfig{TenantID: identity.TenantID(tenants[0]), ActorID: r.ActorID, ActorPolicyNamespace: r.ActorPolicyNamespace, RetentionPolicyVersion: r.RetentionPolicyVersion, BatchSize: r.BatchSize})
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_deletion_api_key_revoker"}
		}
	}
	// Both immutable views borrow the same native owners/pool. HTTP selection
	// must narrow authority before mutation, not merely suppress its response.
	return &apiKeyState{native: native, selfOnly: selfOnly, configuration: n.Configuration, maximum: n.MaximumDuration, legacy: n.LegacyConfiguration != (apikey.Configuration{}), organization: n.OrganizationOwned, metadataPaging: n.MetadataPaging, valkey: projection, quotaReduction: n.QuotaReduction, usage: n.Usage != nil, retained: n.RetainedRevision != nil, commandEvidence: n.CommandEvidenceRetention, archive: archive, narrowing: narrowing, deletion: deletion, legacyAdministrator: legacyAdministrator}, nil
}

func (APIKeyConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.APIKeyConfiguration(redacted)")
}
func (APIKeyConfiguration) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (APIKeyConfiguration) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }
