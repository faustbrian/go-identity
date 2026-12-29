package reference

import (
	"context"
	"errors"
	"fmt"
	auth "github.com/faustbrian/go-authentication/v3"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"io"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// OrganizationConfiguration opts into native explicit-organization membership
// over this graph's current verified-password bearer sessions. It enables no
// HTTP or domain proofs. Core.Teams explicitly selects native teams;
// LifecycleVersion 1 additionally selects exact reads, rename and terminal
// deletion after the forward migrations. Teams grant no organization role.
// Core.DynamicRoles explicitly selects native custom permissions; its immutable
// catalog is shared exactly with the native contributor. TeamBindingsVersion1
// additionally requires selected team lifecycle and its native binding schema.
// OwnerTransfer and Lifecycle independently
// select their native password-proof profiles, never HTTP routes. Core.Clock
// must be nil; the graph supplies its system clock. Counters selects protected
// PostgreSQL command admission in the existing risk schema, not a replacement
// risk evaluator. Custody retains the native original-key encryption profile.
// ConfigurationID and bounded, concurrent-safe ID callbacks must remain stable
// for original recovery. Change the configuration ID for material policy changes.
type OrganizationConfiguration struct {
	Core                 organization.Config
	Repository           organizationpg.Config
	Counters             riskpg.Config
	Custody              organizationpg.OperationCustodyConfig
	ConfigurationID      string
	SelectOrganizationID func(context.Context) (organization.ID, error)
	// OrganizationFields selects the native ordinary organization-only schema.
	// Its optional migration and HTTP field view remain independently selected.
	OrganizationFields *organization.OrganizationFieldsConfig
	// TeamFields selects the separately migrated native ordinary TEAM schema.
	// Existing team lifecycle and HTTP mutation selection remain required.
	TeamFields    *organization.TeamFieldsConfig
	Invitations   *OrganizationInvitationConfiguration
	OwnerTransfer *OrganizationOwnerTransferConfiguration
	Lifecycle     *OrganizationLifecycleConfiguration
	// Deletion selects native organization deletion up to deletion-pending
	// and its Go-only legal-hold owner. It requires Lifecycle and exposes no
	// HTTP unless HTTPOrganization DeletionPlan or Delete is also selected.
	Deletion *OrganizationDeletionConfiguration
	// ActiveSelection enables native exact password-bearer session selection.
	// HTTP set/read operations remain separately opt-in.
	ActiveSelection bool
	// ActiveTeamSelection independently enables native exact-session team
	// preferences for the existing ordinary password cookie and stored CSRF.
	// It requires native teams, does not select organization-scoped browser
	// admission, and exposes no HTTP unless ActiveTeamSet is also selected.
	ActiveTeamSelection bool
	// DirectRoleBindings selects native keyed assignment/natural revocation and
	// its independent optional migration history. Core.DynamicRoles is required;
	// neither team bindings nor HTTP binding mutations are enabled by this flag.
	DirectRoleBindings bool
	// MemberRoles selects native member.update with an explicit custom role
	// set and optional team set. Core.DynamicRoles is required; team sets
	// also need Core.Teams. It adds no HTTP unless HTTPOrganization
	// MemberUpdateRoles is also selected.
	MemberRoles bool
	// TeamRoleBindings selects native keyed team assignment/natural revocation
	// and its separate lookup history. Core.DynamicRoles.TeamBindingsVersion 1
	// is required. Direct binding operations and HTTP mutations stay independent.
	TeamRoleBindings bool
	// RoleProjection opts into the native scoped direct+provider role metadata
	// projection. PostgreSQL authority and permission evaluation remain mandatory.
	RoleProjection *OrganizationRoleProjectionConfiguration
}

// OrganizationLifecycleConfiguration selects the local native archive/restore
// profile using distinct real password action sources. Both must use the same
// explicit audience, bearer transport and no CSRF keys. Leave Core.Lifecycle
// zero; the graph injects its matching policy. No external cascade is selected.
type OrganizationLifecycleConfiguration struct {
	Archive, Restore passwordpg.ActionPrimaryConfig
}

// Format redacts retained primary configuration and keys.
func (OrganizationLifecycleConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationLifecycleConfiguration(redacted)")
}

// MarshalJSON rejects export of deployment custody.
func (OrganizationLifecycleConfiguration) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of deployment custody.
func (OrganizationLifecycleConfiguration) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// OrganizationOwnerTransferConfiguration selects native ownership transfer
// using this graph's real password-verification owner. Primary must select
// identity.organization.owner-transfer, an existing issuance audience and bearer
// transport with no CSRF keys. Its audience is injected into Core; callers must
// leave Core.OwnerTransferAudience empty to avoid competing configuration.
type OrganizationOwnerTransferConfiguration struct {
	Primary passwordpg.ActionPrimaryConfig
}

// OrganizationInvitationConfiguration additionally selects genuine intended-
// recipient invitations. Issuer and Preparation retain native capability keys;
// their clocks must be nil for graph injection. Delivery uses the graph's owned
// queue, templates and selected provider/policy versions. The supplied endpoint
// and scope key retain the native purpose/recipient/organization-bound link.
// No application contributor, store, renderer or workflow is accepted.
type OrganizationInvitationConfiguration struct {
	Policy                         organization.InvitationConfig
	Issuer                         issuerpg.IssuerConfig
	Preparation                    issuerpg.IssuancePreparationConfig
	ConfigurationID                string
	SelectInvitationID             func(context.Context) (organization.ID, error)
	TemplateID                     string
	TemplateVersion                uint32
	PolicyVersion, ProviderVersion uint64
	LocaleChain                    []string
	Endpoint                       string
	ScopeKey                       [32]byte
}

// Format redacts retained keys and deployment configuration.
func (OrganizationConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationConfiguration(redacted)")
}

// MarshalJSON rejects serialization of deployment secrets.
func (OrganizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText rejects serialization of deployment secrets.
func (OrganizationConfiguration) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// Format redacts capability and delivery deployment configuration.
func (OrganizationInvitationConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationInvitationConfiguration(redacted)")
}

// MarshalJSON rejects serialization of capability and delivery secrets.
func (OrganizationInvitationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText rejects serialization of capability and delivery secrets.
func (OrganizationInvitationConfiguration) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

type organizationState struct {
	// retirement forwards committed archives to the API-key archive revoker
	// when one is selected; nil otherwise.
	retirement          *retirementForwarder
	fieldsProfile       organization.OrganizationFieldsProfile
	teamFieldsProfile   organization.TeamFieldsProfile
	repository          *organizationpg.Repository
	roleProjection      bool
	operations          *organizationpg.OperationService
	permissionConfig    organization.Config
	directoryPermission *organization.Service
	invitations         *organizationpg.InvitationService
	mfaInvitations      *organizationpg.MFAPasswordInvitationReader
	sender              *organizationpg.InvitationOperationService
	limits              capability.Limits
	maximum             time.Duration
	provider            uint64
	transferAudience    string
	transferProofs      *passwordpg.Repository
	lifecycle           *organizationpg.Service
	lifecycleProofs     *passwordpg.Repository
	// actionProofs resolves an owner action's proofID: the password proof
	// store, and with a TOTP profile also the factor proof store.
	actionProofs          auth.ReauthenticationSource
	lifecycleAudience     string
	deletion              *organizationDeletionState
	teams                 bool
	teamLifecycle         bool
	teamsNative           *organizationpg.Service
	dynamicRoles          bool
	teamRoleBindings      bool
	directRoleBindings    bool
	memberRoles           bool
	teamRoleOperations    bool
	activeSelection       bool
	teamSelectionSessions *session.SessionService
	teamSelectionSchema   string
}

func composeOrganization(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, queue *deliverypg.EnqueueService, proofs *passwordVerificationState, mfaOwner *mfaEnrollmentState, otpOwner *mfaOTPEnrollmentState, keyOwner *mfapg.SecurityKeyActiveStepUpService, profiles referenceWorkflowProfiles) (*organizationState, error) {
	if c.Organization == nil {
		return nil, nil
	}
	n := *c.Organization
	invalid := identity.InvalidInputError{Field: "reference_organization"}
	var fieldsProfile organization.OrganizationFieldsProfile
	var teamFieldsProfile organization.TeamFieldsProfile
	if n.TeamFields != nil {
		profile, err := n.TeamFields.Profile()
		if err != nil || n.Core.Teams.MaximumTeams == 0 || n.Core.Teams.LifecycleVersion != 1 {
			return nil, invalid
		}
		teamFieldsProfile = profile
	}
	if n.OrganizationFields != nil {
		profile, err := n.OrganizationFields.Profile()
		if err != nil {
			return nil, invalid
		}
		fieldsProfile = profile
	}
	if (n.DirectRoleBindings || n.MemberRoles) && n.Core.DynamicRoles.Version == 0 {
		return nil, invalid
	}
	if n.TeamRoleBindings && n.Core.DynamicRoles.TeamBindingsVersion != 1 {
		return nil, invalid
	}
	if n.Core.Domains.Validate() != nil || n.Core.Domains != (organization.DomainConfig{}) && c.SSODomainVerification == nil {
		return nil, invalid
	}
	if c.OTP == nil || c.PasswordSignin == nil || sessions == nil || d.PostgreSQL == nil || c.Delivery == nil || queue == nil || n.Core.Clock != nil || n.Core.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion || n.Counters.PolicyVersion != n.Core.PolicyVersion || n.Counters.Schema != c.Velocity.Schema || n.Counters.CommandCounters == nil || !n.Counters.EnforceLockouts || n.Repository.MaximumDuration > n.Core.MaximumDuration || n.Core.Teams.Validate() != nil || n.Core.DynamicRoles.Validate() != nil || n.Core.DynamicRoles.TeamBindingsVersion != 0 && n.Core.Teams.LifecycleVersion != 1 || n.Core.Lifecycle != (organization.LifecycleConfig{}) || n.Core.OwnerTransferAudience != "" {
		return nil, invalid
	}
	// The native organization contributor admits the verified password profile
	// and, in a password/TOTP graph, completed TOTP sessions. Owner transfer and
	// lifecycle add a TOTP-enrolled owner's profile (a one-use action-bound
	// TOTP step-up), which the MFA step-up issuer must select. Active selection
	// and active team admit completed TOTP sessions beside single-factor ones;
	// their factor is fenced in each selection's Work. Their session records
	// live in the password sign-in session schema.
	selection, err := sessionAdmissionSelection(c)
	mfa := c.PasswordSignin.MFA != nil
	if err != nil || selection.Verified == nil || mfa && (n.ActiveSelection || n.ActiveTeamSelection) && c.PasswordSignin.Native.Session.Schema != c.Session.Native.Execution.Repository.Schema {
		return nil, identity.InvalidInputError{Field: "reference_organization_profile"}
	}
	totpPrimary := func(primary passwordpg.ActionPrimaryConfig) (*passwordpg.ActionPrimarySource, error) {
		// An OTP-only or security-key-only graph has no TOTP step-up: its
		// owners use those profiles alone.
		if !mfa || c.MFAEnrollment == nil && (otpOwner != nil && otpOwner.active != nil || keyOwner != nil) {
			return nil, nil
		}
		// The step-up's proofs carry its one audience, so the action's
		// audience must be that audience.
		if mfaOwner == nil || mfaOwner.stepup == nil || c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil || primary.Audience != c.MFAEnrollment.ActiveStepUp.Audience {
			return nil, identity.InvalidInputError{Field: "reference_organization_totp_primary"}
		}
		factor, err := mfapg.NewOrganizationActionFactorSource(mfaOwner.stepup, auth.Purpose(primary.Action))
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_totp_primary"}
		}
		source, err := passwordpg.NewActionTOTPPrimarySource(proofs.native, factor, primary)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_totp_primary"}
		}
		return source, nil
	}
	// otpPrimary is the action's OTP-enrolled owner profile, selected only
	// when the OTP step-up issues proofs for that action.
	otpPrimary := func(primary passwordpg.ActionPrimaryConfig) (*passwordpg.ActionPrimarySource, error) {
		if !mfa || otpOwner == nil || otpOwner.active == nil || c.MFAOTPEnrollment == nil || c.MFAOTPEnrollment.ActiveStepUp == nil ||
			!slices.Contains(c.MFAOTPEnrollment.ActiveStepUp.Native.OrganizationActions, auth.Purpose(primary.Action)) {
			return nil, nil
		}
		if primary.Audience != c.MFAOTPEnrollment.ActiveStepUp.Native.Audience {
			return nil, identity.InvalidInputError{Field: "reference_organization_otp_primary"}
		}
		factor, err := mfapg.NewOrganizationActionOTPFactorSource(otpOwner.active, auth.Purpose(primary.Action))
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_otp_primary"}
		}
		source, err := passwordpg.NewActionTOTPPrimarySource(proofs.native, factor, primary)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_otp_primary"}
		}
		return source, nil
	}
	// securityKeyPrimary is the action's security-key enrolled owner profile,
	// selected only when the security-key step-up issues proofs for that
	// action. Its proofs are also bound to the action's organization.
	securityKeyPrimary := func(primary passwordpg.ActionPrimaryConfig) (*passwordpg.ActionPrimarySource, error) {
		if !mfa || keyOwner == nil || c.SecurityKeys == nil || c.SecurityKeys.StepUp == nil ||
			!slices.Contains(c.SecurityKeys.StepUp.Native.OrganizationActions, auth.Purpose(primary.Action)) {
			return nil, nil
		}
		if primary.Audience != c.SecurityKeys.StepUp.Native.Audience {
			return nil, identity.InvalidInputError{Field: "reference_organization_security_key_primary"}
		}
		factor, err := mfapg.NewOrganizationActionSecurityKeyFactorSource(keyOwner, auth.Purpose(primary.Action))
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_security_key_primary"}
		}
		source, err := passwordpg.NewActionTOTPPrimarySource(proofs.native, factor, primary)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_security_key_primary"}
		}
		return source, nil
	}
	n.Core.Clock = clock.System{}
	e := c.Session.Native.Execution
	// DigestKey intentionally exposes no raw key/version accessor. A harmless
	// syntactically valid probe recovers only its public version for the native
	// contributor's retained-key index, as that constructor itself validates.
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
	admission := organizationpg.ContributorConfig{Session: e.Repository, Profile: *selection.Verified, LookupKeys: lookup, PolicyID: n.Core.PolicyID, PolicyVersion: n.Core.PolicyVersion, MaximumMembers: n.Core.MaximumMembers, MaximumPerUser: n.Core.MaximumPerUser, MaximumPerTenant: n.Core.MaximumPerTenant}
	admission.MFAPassword = mfa
	n.Core.MFAPassword = mfa
	admission.OrganizationFields = n.OrganizationFields
	admission.TeamFields = n.TeamFields
	admission.ActiveOrganization = n.ActiveSelection
	admission.Teams = n.Core.Teams
	admission.Domains = n.Core.Domains
	admission.DynamicRoles = n.Core.DynamicRoles
	admission.MemberRoles = n.MemberRoles
	teamSessions, teamAdmission, err := composeOrganizationActiveTeam(c, d, *selection.Verified)
	if err != nil {
		return nil, err
	}
	admission.ActiveTeam = teamAdmission
	if n.OwnerTransfer != nil {
		primary := n.OwnerTransfer.Primary
		if proofs == nil || proofs.native == nil || proofs.proofs == nil || primary.Action != string(organization.OwnerTransfer) || primary.Transport != session.CredentialBearer || len(primary.CSRFKeys) != 0 {
			return nil, identity.InvalidInputError{Field: "reference_organization_transfer"}
		}
		admission.OwnerTransferPrimary, err = passwordpg.NewActionPrimarySource(proofs.native, primary)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_transfer_primary"}
		}
		if admission.OwnerTransferTOTPPrimary, err = totpPrimary(primary); err != nil {
			return nil, err
		}
		if admission.OwnerTransferOTPPrimary, err = otpPrimary(primary); err != nil {
			return nil, err
		}
		if admission.OwnerTransferSecurityKeyPrimary, err = securityKeyPrimary(primary); err != nil {
			return nil, err
		}
		n.Core.OwnerTransferAudience = primary.Audience
	}
	if n.Lifecycle != nil {
		archive, restore := n.Lifecycle.Archive, n.Lifecycle.Restore
		if proofs == nil || proofs.native == nil || proofs.proofs == nil || archive.Action != string(organization.Archive) || restore.Action != string(organization.Restore) || archive.Audience != restore.Audience || archive.Transport != session.CredentialBearer || restore.Transport != session.CredentialBearer || len(archive.CSRFKeys) != 0 || len(restore.CSRFKeys) != 0 {
			return nil, identity.InvalidInputError{Field: "reference_organization_lifecycle"}
		}
		admission.ArchivePrimary, err = passwordpg.NewActionPrimarySource(proofs.native, archive)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_archive_primary"}
		}
		admission.RestorePrimary, err = passwordpg.NewActionPrimarySource(proofs.native, restore)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_organization_restore_primary"}
		}
		if admission.ArchiveTOTPPrimary, err = totpPrimary(archive); err != nil {
			return nil, err
		}
		if admission.RestoreTOTPPrimary, err = totpPrimary(restore); err != nil {
			return nil, err
		}
		if admission.ArchiveOTPPrimary, err = otpPrimary(archive); err != nil {
			return nil, err
		}
		if admission.RestoreOTPPrimary, err = otpPrimary(restore); err != nil {
			return nil, err
		}
		if admission.ArchiveSecurityKeyPrimary, err = securityKeyPrimary(archive); err != nil {
			return nil, err
		}
		if admission.RestoreSecurityKeyPrimary, err = securityKeyPrimary(restore); err != nil {
			return nil, err
		}
		n.Core.Lifecycle = organization.LifecycleConfig{Version: 1, ProofAudience: archive.Audience}
		admission.Lifecycle = n.Core.Lifecycle
	}
	var repository *organizationpg.Repository
	projection, err := composeOrganizationRoleProjection(c, d)
	if err != nil {
		return nil, err
	}
	if projection != nil {
		repository, err = organizationpg.NewRepositoryWithProviderRoleProjection(d.PostgreSQL, n.Repository, *projection)
	} else if c.EnterpriseOIDC != nil && c.EnterpriseOIDC.RoleSync != nil || c.EnterpriseSAML != nil && c.EnterpriseSAML.RoleSync != nil || enterpriseOAuth2HasRoleSnapshotHistory(c.EnterpriseOAuth2) {
		repository, err = organizationpg.NewRepositoryWithProviderRoleGrants(d.PostgreSQL, n.Repository)
	} else {
		repository, err = organizationpg.NewRepository(d.PostgreSQL, n.Repository)
	}
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_repository"}
	}
	participant, err := organizationpg.NewContributor(repository, admission)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_admission"}
	}
	counters, err := riskpg.NewRepository(n.Counters)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_counters"}
	}
	domain, err := kernel.NewRepository(d.PostgreSQL, kernel.Config{MaximumDuration: n.Repository.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, invalid
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, invalid
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, counters, participant})
	if err != nil {
		return nil, invalid
	}
	query := c.OTP.RequestKeys.Policy
	query.Clock = clock.System{}
	coordinatorConfig := c.OTP.Coordinator
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(d.PostgreSQL, registry, coordinatorConfig)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_coordinator"}
	}
	var retirement *retirementForwarder
	var observers []organizationpg.LifecycleObserver
	if c.APIKey != nil && c.APIKey.OrganizationArchive != nil {
		retirement = &retirementForwarder{}
		observers = []organizationpg.LifecycleObserver{retirement}
	}
	service, err := organizationpg.NewService(participant, organizationpg.ServiceConfig{Core: n.Core, Sessions: sessions.reader, TeamSelectionSessions: teamSessions, Authorization: query.Authorization, Risk: counters, Coordinator: coordinator, Registry: registry, LifecycleObservers: observers})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_service"}
	}
	operations, err := organizationpg.NewOperationService(service, organizationpg.OperationServiceConfig{ConfigurationID: n.ConfigurationID, Coordinator: coordinatorConfig, RequestKeys: c.OTP.RequestKeys, Custody: n.Custody, NewOrganizationID: n.SelectOrganizationID})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_operations"}
	}
	state := &organizationState{retirement: retirement, repository: repository, operations: operations, permissionConfig: n.Core, maximum: n.Core.MaximumDuration, teams: n.Core.Teams.MaximumTeams != 0}
	state.fieldsProfile = fieldsProfile
	state.teamFieldsProfile = teamFieldsProfile
	state.roleProjection = projection != nil
	state.activeSelection = n.ActiveSelection
	state.teamSelectionSessions = teamSessions
	if teamSessions != nil {
		state.teamSelectionSchema = e.Repository.Schema
	}
	state.dynamicRoles, state.teamRoleBindings = n.Core.DynamicRoles.Version != 0, n.Core.DynamicRoles.TeamBindingsVersion == 1
	state.directRoleBindings = n.DirectRoleBindings
	state.memberRoles = n.MemberRoles
	state.teamRoleOperations = n.TeamRoleBindings
	if state.teams {
		state.teamsNative, state.teamLifecycle = service, n.Core.Teams.LifecycleVersion == 1
	}
	// In a password/MFA graph an MFA-enrolled owner deletes with the
	// delete-bound TOTP or OTP step-up, as for archive and restore.
	var deletionTOTP, deletionOTP, deletionSecurityKey *passwordpg.ActionPrimarySource
	if n.Deletion != nil {
		if deletionSecurityKey, err = securityKeyPrimary(n.Deletion.Primary); err != nil {
			return nil, err
		}
		if deletionTOTP, err = totpPrimary(n.Deletion.Primary); err != nil {
			return nil, err
		}
		if deletionOTP, err = otpPrimary(n.Deletion.Primary); err != nil {
			return nil, err
		}
	}
	if n.Lifecycle != nil || n.OwnerTransfer != nil {
		state.actionProofs = proofs.proofs
		if mfa {
			resolver := organizationActionProofs{password: proofs.proofs}
			if admission.ArchiveTOTPPrimary != nil || admission.RestoreTOTPPrimary != nil || admission.OwnerTransferTOTPPrimary != nil || deletionTOTP != nil {
				resolver.factors, err = mfapg.NewFactorVerificationSource(d.PostgreSQL, min(n.Core.MaximumDuration, 5*time.Second))
				if err != nil {
					return nil, identity.InvalidInputError{Field: "reference_organization_totp_primary"}
				}
			}
			if admission.ArchiveOTPPrimary != nil || admission.RestoreOTPPrimary != nil || admission.OwnerTransferOTPPrimary != nil || deletionOTP != nil {
				resolver.otpFactors, err = mfapg.NewOTPFactorVerificationSource(d.PostgreSQL, min(n.Core.MaximumDuration, 5*time.Second))
				if err != nil {
					return nil, identity.InvalidInputError{Field: "reference_organization_otp_primary"}
				}
			}
			if admission.ArchiveSecurityKeyPrimary != nil || admission.RestoreSecurityKeyPrimary != nil || admission.OwnerTransferSecurityKeyPrimary != nil || deletionSecurityKey != nil {
				resolver.securityKeyFactors, err = mfapg.NewSecurityKeyFactorVerificationSource(d.PostgreSQL, min(n.Core.MaximumDuration, 5*time.Second))
				if err != nil {
					return nil, identity.InvalidInputError{Field: "reference_organization_security_key_primary"}
				}
			}
			state.actionProofs = resolver
		}
	}
	if n.Lifecycle != nil {
		state.lifecycle, state.lifecycleProofs, state.lifecycleAudience = service, proofs.proofs, n.Core.Lifecycle.ProofAudience
	}
	if n.OwnerTransfer != nil {
		state.transferAudience, state.transferProofs = n.Core.OwnerTransferAudience, proofs.proofs
	}
	if n.Deletion != nil {
		if state.deletion, err = composeOrganizationDeletion(c, profiles, d.PostgreSQL, d.EnvelopeKeys, sessions, n, proofs, operations, deletionTOTP, deletionOTP, deletionSecurityKey); err != nil {
			return nil, err
		}
	}
	if n.Invitations == nil {
		return state, nil
	}
	i := *n.Invitations
	if i.Issuer.Crypto.Clock != nil || i.Preparation.Clock != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_invitation_clock"}
	}
	i.Issuer.Crypto.Clock, i.Preparation.Clock = time.Now, time.Now
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_invitation_crypto"}
	}
	deliverer, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_invitation_delivery"}
	}
	renderer, err := delivery.NewTemplateRenderer(c.Delivery.Templates)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_invitation_templates"}
	}
	policy, ok := c.Delivery.Enqueue.Policies[i.PolicyVersion]
	if !ok || c.Delivery.Enqueue.Custody.ProviderProfiles[i.ProviderVersion].PolicyVersion != i.PolicyVersion {
		return nil, identity.InvalidInputError{Field: "reference_organization_invitation_policy"}
	}
	state.invitations, err = organizationpg.NewInvitationService(repository, organizationpg.InvitationServiceConfig{Core: n.Core, Invitation: i.Policy, Admission: admission, Sessions: sessions.reader, Authorization: query.Authorization, Coordinator: coordinatorConfig, Risk: counters, Issuer: i.Issuer, Preparation: i.Preparation, Delivery: organizationpg.InvitationDeliveryConfig{Owner: deliverer, Status: queue, Renderer: renderer, Policy: policy, PolicyVersion: i.PolicyVersion, ProviderVersion: i.ProviderVersion, StatusPolicyVersion: c.Delivery.Enqueue.PolicyVersion, TemplateID: i.TemplateID, TemplateVersion: i.TemplateVersion, LocaleChain: i.LocaleChain, Endpoint: i.Endpoint, ScopeKey: i.ScopeKey}})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_invitation"}
	}
	state.sender, err = organizationpg.NewInvitationOperationService(state.invitations, organizationpg.InvitationOperationServiceConfig{ConfigurationID: i.ConfigurationID, RequestKeys: c.OTP.RequestKeys, Custody: n.Custody, NewInvitationID: i.SelectInvitationID})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_invitation_sender"}
	}
	state.limits = i.Issuer.Crypto.Limits
	state.provider = i.ProviderVersion
	return state, nil
}

// organizationActionProofs resolves an owner action's proof ID in the
// password proof store and, when absent there, in the TOTP and then, when
// OTP profiles are selected, the OTP factor proof store; each store holds
// distinct random IDs and the action owner authenticates the record it
// gets, refusing one of another kind. Any other store error is returned as
// is.
type organizationActionProofs struct {
	password   *passwordpg.Repository
	factors    *mfapg.FactorVerificationSource
	otpFactors *mfapg.FactorVerificationSource
	// securityKeyFactors reads security-key step-up proofs.
	securityKeyFactors *mfapg.FactorVerificationSource
}

func (p organizationActionProofs) Reauthentication(ctx context.Context, id auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	record, err := p.password.Reauthentication(ctx, id)
	if !errors.Is(err, auth.ErrInvalidProof) {
		return record, err
	}
	for _, store := range []*mfapg.FactorVerificationSource{p.factors, p.otpFactors, p.securityKeyFactors} {
		if store == nil {
			continue
		}
		record, err = store.Reauthentication(ctx, id)
		if !errors.Is(err, auth.ErrInvalidProof) {
			return record, err
		}
	}
	return record, err
}
