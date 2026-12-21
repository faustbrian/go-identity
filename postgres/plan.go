package postgres

import (
	"crypto/sha256"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// CommandPlan is the complete declaration supplied by a PostgreSQL composition
// adapter before reservation. Contributors are ordered exact registry entries;
// Audits declare mandatory event slots, and Digest binds this declaration to
// the exact command and its authoritative retained-key fingerprint. Callers
// must not mutate its slices during admission. Admission owns copies, so later
// changes do not affect execution. Zero is invalid. This value conveys no
// transaction authority. Typed Capability input can be frozen and inspected;
// execution requires its complete selected native profile, never contributor
// names or declaration metadata alone.
// Lifecycle, when present, requires the typed outbox contributor and declares
// the successful mutation notification. Nil preserves the older audit-only
// admission profile; it is not sufficient for a future successful mutation
// commit, which must require its lifecycle and full effect declarations.
type CommandPlan struct {
	// CaptchaConfigurationSuccessor explicitly selects only configuration
	// revision 2 to 3 under the existing native site owner and canonical outbox.
	// False preserves legacy plan bytes and the original 1 to 2 site profiles.
	// This grants no configuration, disablement, secret rotation or execution
	// authority; the native owner still validates the original verifier pair.
	CaptchaConfigurationSuccessor bool
	// SessionBearerSourceVersion binds the original session revision for the
	// closed bearer authorization and issuance profiles.
	SessionBearerSourceVersion uint64
	// OAuthAccountAccessTokenGeneration binds the unchanged vault generation
	// of the exact audit-only provider-access command. It carries no token data.
	OAuthAccountAccessTokenGeneration uint64
	// PrivacyExportDownloadGeneration is the unchanged publication version
	// selected by an exact audit-only download issuance or consumption profile.
	PrivacyExportDownloadGeneration uint64
	// PrivacyExportCancellationVersion is the status-derived incarnation
	// fence of the closed owner cancellation command, not a phase counter.
	PrivacyExportCancellationVersion uint64
	// SSOBreakGlassPolicyVersion is the unchanged enforcement revision of an
	// audit-only recovery operation. PrepareCommandPlan derives it from the
	// bound command. Other operations must leave it zero.
	SSOBreakGlassPolicyVersion uint64
	// SSOBreakGlassConsumption freezes only an exact consume command's
	// original effect identities for authorized recovery. It carries no proof
	// bytes, session credential or independent permission.
	SSOBreakGlassConsumption *SSOBreakGlassConsumeIntent
	// SCIMReconcileDryRunVersion binds the original unchanged connection
	// version of the exact managed dry-run command. It authorizes no repair.
	SCIMReconcileDryRunVersion uint64
	// SCIMManagedReconcileWithdrawal retains only an original parent's exact
	// membership-only child commitment, never authority from a dry-run.
	SCIMManagedReconcileWithdrawal *SCIMManagedReconcileWithdrawalPlan
	// SCIMReconcileApply retains one original child selection for protected
	// preparation only, independently of its later withdrawal outcome.
	SCIMReconcileApply *SCIMManagedReconcileApplyPlan
	// SCIMBulkDenial freezes a supported no-effect SCIM Bulk denial. It has
	// no lifecycle or successful result.
	SCIMBulkDenial FeatureFailureCode
	// SCIMUserUpdate retains only the closed native update's required core CAS
	// and original core version for participant recovery, not SCIM generation.
	// Nil preserves all other historical plan encodings.
	SCIMUserUpdate *SCIMUserUpdatePlan
	// APIKeyVerification freezes the closed read-only authentication attempt and
	// its optional same-command permission reduction. Nil preserves existing
	// non-verification profiles; the native verification schema requires it.
	// It is not permission to commit an arbitrary error or omit ordinary effects.
	APIKeyVerification *APIKeyVerificationPlan
	// OrganizationInvitationOrigin retains original organization correlation in
	// the invitation-send journal before any generated output or domain row.
	// Nil preserves historical bytes; it cannot support origin lookup recovery.
	OrganizationInvitationOrigin *OrganizationInvitationOriginPlan
	// MFACompletion selects the closed session-producing factor profile, not
	// enrollment verification or a caller-provided authentication proof.
	MFACompletion *MFACompletionPlan
	// MFAContinuation freezes the challenge-only alternative to password or
	// magic-link session issuance. Metadata alone grants no authentication.
	MFAContinuation *MFAContinuationPlan
	// MagicLinkRegistration freezes a prospective account creation in the
	// consuming transaction. Nil preserves the existing signin declaration.
	// This structural input grants neither email-possession nor creation authority.
	MagicLinkRegistration *MagicLinkRegistrationPlan
	// PasskeyRegistration selects prospective passkey-only creation under the
	// exact anonymous signup verification profile. Nil preserves old plan bytes.
	PasskeyRegistration *PasskeyRegistrationPlan
	// SignupAcceptance declares the anonymous password-signup alternative which
	// commits a neutral acknowledgement rather than creating a conflicting account.
	// False preserves historical declarations; this flag grants no authority.
	SignupAcceptance bool
	// SignupCaptchaRequired selects the closed email signup preparation profile.
	// The original declaration has no evidence; the generated command must
	// attach the exact signed use before the native transaction can begin.
	SignupCaptchaRequired bool
	// MagicLinkRequestAcceptance freezes the anonymous signup-by-link request's
	// neutral no-issuance/no-delivery alternative for a final mailbox collision.
	// It preserves the request lifecycle and audit; it does not grant permission
	// to suppress effects. Only the kernel's protected prospective selector can
	// select this branch. False preserves historical request declaration bytes.
	MagicLinkRequestAcceptance bool
	// PhoneSignupRequestAcceptance freezes the exact anonymous phone signup
	// request's neutral no-challenge/no-delivery alternative. Only the protected
	// original-number selector may suppress declared effects; false preserves
	// existing declaration bytes and does not change ordinary phone enrollment.
	PhoneSignupRequestAcceptance bool
	// IdentifierAdmission selects an exact read-only session checker, not a
	// durable effect participant. Nil preserves historical plan bytes. Public
	// identifier execution remains disabled until native composition is complete.
	IdentifierAdmission *ContributorDescriptor
	Contributors        []ContributorDescriptor
	Audits              []AuditPlan
	Lifecycle           *LifecyclePlan
	// Delivery enlists encrypted effects under this original command, never
	// an independently committable enqueue operation. Nil leaves bytes unchanged.
	Delivery *DeliveryPlan
	// CapabilityIssuance declares original-command production, independently
	// from consuming an existing one-use capability. Nil preserves history.
	CapabilityIssuance *CapabilityIssuancePlan
	// Capability declares a typed one-use participant input. Identifier reservation
	// requires its registered reservation contributor; domain execution is disabled.
	Capability *CapabilityPlan
	// AccountLinkState freezes the distinct original OAuth callback-state input
	// only for the closed explicit-self prepared account-link profile. Capability
	// remains nil before exchange and names the final canonical link grant after
	// authenticated output attachment. State is never substituted for that grant.
	// Nil preserves all historical single-input plan bytes. Metadata alone does
	// not enable preparation or execution; both inputs require complete phases.
	AccountLinkState *CapabilityPlan
	// OTP freezes one server-issued submission and its native scope versions.
	// Declaration alone cannot enable reservation, counted denial or execution.
	// Nil preserves historical plan bytes; the full native phases are required.
	OTP *OTPAttemptPlan
	// RiskEvidence freezes a signed reset-initiation precheck. The exact registered
	// risk reservation participant is required; domain execution remains disabled.
	RiskEvidence *RiskEvidencePlan
	// CaptchaEvidence declares consuming custody, not issuance replay. It shares
	// the exact risk owner with counters/phone evidence where declared. Preparation
	// and reservation require its typed native validation/reservation contributor.
	// Domain execution and pending release/recovery remain closed until their
	// current-check, finalization and proof-bound release phases are complete.
	CaptchaEvidence *CaptchaEvidencePlan
	// CommandCounters declares protected-command durable counter admission.
	// It requires the exact native risk participant; no raw dimensions are stored.
	CommandCounters *CommandCounterPlan
	// CaptchaReplayReservation declares the native CAPTCHA issuance participant's
	// durable alias reservation/rebind before domain work. False preserves old
	// plan bytes. Only the exact CAPTCHA issuance schemas admit this phase; the
	// immutable command carries its signed original aliases and configuration.
	CaptchaReplayReservation bool
	// Feature declares one exact registered feature schema. Kernel digests reject
	// it; native execution additionally requires SubjectType and typed phases.
	Feature *FeatureRegistration
	// SubjectType fixes the feature audit/lifecycle primary target kind. Empty
	// retains the historical structural-only v1 profile; native execution needs
	// a canonical lowercase audit kind and the registered typed feature phases.
	// Kernel plans reject it. It is copied and bound in the v2 feature digest.
	SubjectType string
	Digest      [32]byte
}

// KernelPlanDigest returns a domain-separated SHA-256 digest of the current
// kernel-only plan, command binding and nonzero authoritative fingerprint.
// It uses deterministic CBOR and preserves contributor order and every audit
// field. Digest itself is excluded. This is binding, not authentication or
// proof that the fingerprint is authoritative: the sole coordinator must
// resolve retained fingerprint keys and compute it from the typed command.
// Canonical explicit-self account links use a distinct closed envelope with
// mandatory counter and native provider declarations in addition to the four
// kernel/capability participants. This preserves older kernel-plan bytes.
// Exactly one identity/postgres and one audit/postgres contributor are required;
// a lifecycle declaration additionally requires exactly one outbox/postgres
// identity.lifecycle v1 contributor. A capability declaration requires lifecycle
// plus exactly one capability.one-use v1 contributor. Existing audit-only and
// lifecycle digest bytes remain unchanged. Digest preparation does not activate
// that participant: reservation additionally requires the typed contributor;
// domain execution remains disabled until its remaining phases exist.
// Feature/one-time contributors without typed inputs are rejected, not
// silently omitted. Invalid inputs return redacted identity.InvalidInputError. It does
// no I/O or callbacks. Concurrent calls require immutable caller-owned inputs.
func KernelPlanDigest(binding identity.CommandBinding, fingerprint [32]byte, plan CommandPlan) ([32]byte, error) {
	encoded, err := encodeKernelPlan(binding, fingerprint, plan)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// The journal freezes the exact digest input, not a second serialization that
// can disagree with admission or omit a participant field.
func encodeKernelPlan(binding identity.CommandBinding, fingerprint [32]byte, plan CommandPlan) ([]byte, error) {
	if plan.CaptchaConfigurationSuccessor {
		return nil, invalidPlan()
	}
	if plan.SCIMReconcileApply != nil || scimManagedReconcileApplyClaimed(binding.OperationID, binding.SchemaID) {
		return nil, invalidPlan()
	}
	if plan.SCIMManagedReconcileWithdrawal != nil || scimManagedReconcileWithdrawalClaimed(binding.OperationID, binding.SchemaID) {
		return nil, invalidPlan()
	}
	if plan.SessionBearerSourceVersion != 0 || plan.OAuthAccountAccessTokenGeneration != 0 || oauthAccountAccessTokenClaimed(binding.OperationID, binding.SchemaID) {
		return nil, invalidPlan()
	}
	if binding.OperationID == privacyExportRequestOperation {
		return encodePrivacyExportRequestPlan(binding, fingerprint, plan)
	}
	if plan.PrivacyExportDownloadGeneration != 0 || plan.PrivacyExportCancellationVersion != 0 || plan.SSOBreakGlassPolicyVersion != 0 || plan.SSOBreakGlassConsumption != nil || plan.SCIMReconcileDryRunVersion != 0 || plan.APIKeyVerification != nil || plan.OrganizationInvitationOrigin != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.MagicLinkRegistration != nil || plan.PasskeyRegistration != nil || plan.MagicLinkRequestAcceptance || plan.PhoneSignupRequestAcceptance {
		return nil, invalidPlan()
	}
	if plan.AccountLinkState != nil {
		return encodeAccountLinkStatePlan(binding, fingerprint, plan)
	}
	if accountUnlinkBinding(binding) && plan.CommandCounters != nil {
		return encodeAccountUnlinkPlan(binding, fingerprint, plan)
	}
	if accountLinkBinding(binding) && plan.CommandCounters != nil {
		return encodeAccountLinkPlan(binding, fingerprint, plan)
	}
	if plan.Delivery != nil {
		return encodeDeliveryWrappedPlan(binding, fingerprint, plan, encodeKernelPlan)
	}
	if plan.CapabilityIssuance != nil {
		return encodeIssuanceWrappedPlan(binding, fingerprint, plan, encodeKernelPlan)
	}
	if plan.SCIMUserUpdate != nil || plan.SignupAcceptance || plan.SignupCaptchaRequired || plan.Feature != nil || plan.SubjectType != "" || plan.RiskEvidence != nil || plan.CaptchaEvidence != nil || plan.CommandCounters != nil || plan.CaptchaReplayReservation || plan.OTP != nil {
		return nil, invalidPlan()
	}
	probe := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Microsecond}
	count := 2
	statusImpersonation := statusImpersonationPlanSelected(binding, plan)
	if statusImpersonation {
		count++
	}
	if plan.Lifecycle != nil {
		count++
	}
	if plan.Capability != nil {
		count++
		if plan.Lifecycle == nil {
			return nil, invalidPlan()
		}
	}
	if probe.Validate() != nil || fingerprint == ([32]byte{}) || len(plan.Contributors) != count || validateKernelAuditPlans(binding, plan.Audits) != nil || validateLifecyclePlan(binding, plan.Lifecycle) != nil || validateCapabilityPlan(binding, plan.Capability) != nil {
		return nil, invalidPlan()
	}
	domains, audits, lifecycles, capabilities := 0, 0, 0, 0
	contributors := make([][]byte, len(plan.Contributors))
	seen := make(map[string]bool, len(plan.Contributors))
	for i, d := range plan.Contributors {
		if !validContributorDescriptor(d) || seen[d.ContractID] {
			return nil, invalidPlan()
		}
		seen[d.ContractID] = true
		switch d.Owner {
		case "identity/postgres":
			domains++
		case "audit/postgres":
			audits++
		case "outbox/postgres":
			if plan.Lifecycle == nil || d.ContractID != "identity.lifecycle" || d.Version != 1 {
				return nil, invalidPlan()
			}
			lifecycles++
		case "capability/postgres":
			if plan.Capability == nil || d.ContractID != "capability.one-use" || d.Version != 1 {
				return nil, invalidPlan()
			}
			capabilities++
		case "identity/impersonation":
			if !statusImpersonation || d != statusImpersonationDescriptor() {
				return nil, invalidPlan()
			}
		default:
			return nil, invalidPlan()
		}
		contributors[i] = cborMap(map[string][]byte{"owner": cborText(d.Owner), "contract_id": cborText(d.ContractID), "version": cborUint(uint64(d.Version))})
	}
	if domains != 1 || audits != 1 || plan.Lifecycle != nil && lifecycles != 1 || plan.Capability != nil && capabilities != 1 {
		return nil, invalidPlan()
	}
	events := make([][]byte, len(plan.Audits))
	for i, p := range plan.Audits {
		events[i] = cborMap(map[string][]byte{
			"event_type": cborText(p.EventType), "schema_version": cborUint(uint64(p.SchemaVersion)),
			"event_index": cborUint(uint64(p.EventIndex)), "binding_digest": cborBytes(p.BindingDigest[:]),
			"retention_policy_version": cborUint(p.RetentionPolicyVersion), "required_record_count": cborUint(uint64(p.RequiredRecordCount)),
			"max_record_bytes": cborUint(uint64(p.MaxRecordBytes)), "max_aggregate_bytes": cborUint(uint64(p.MaxAggregateBytes)), "required": cborBool(p.Required),
		})
	}
	fields := map[string][]byte{"profile": cborText("identity-kernel-plan-v1"), "binding": cborMap(commandScope(binding)), "fingerprint": cborBytes(fingerprint[:]), "contributors": cborArray(contributors), "audits": cborArray(events)}
	if p := plan.Lifecycle; p != nil {
		lifecycle := map[string][]byte{"event_type": cborText(p.EventType), "event_index": cborUint(uint64(p.EventIndex)), "before_version": cborUint(p.BeforeVersion), "after_version": cborUint(p.AfterVersion)}
		if p.CanonicalEventID != "" {
			lifecycle["canonical_event_id"] = cborText(string(p.CanonicalEventID))
		}
		fields["lifecycle"] = cborMap(lifecycle)
	}
	if plan.Capability != nil {
		fields["capability"] = encodeCapabilityPlan(plan.Capability)
	}
	if d := plan.IdentifierAdmission; d != nil {
		if plan.Capability == nil || *d != identifierAdmissionDescriptor() {
			return nil, invalidPlan()
		}
		fields["identifier_admission"] = cborMap(map[string][]byte{"owner": cborText(d.Owner), "contract_id": cborText(d.ContractID), "version": cborUint(uint64(d.Version))})
	}
	return cborMap(fields), nil
}

// admittedKernelPlan never escapes the coordinator boundary. It freezes only
// the supported kernel profile, not arbitrary callbacks or opaque input blobs.
type admittedKernelPlan struct {
	captchaConfigurationSuccessor     bool
	sessionBearerSourceVersion        uint64
	oauthAccountAccessTokenGeneration uint64
	privacyDownloadGeneration         uint64
	privacyExportCancellationVersion  uint64
	ssoBreakGlassPolicyVersion        uint64
	ssoBreakGlassConsumption          *SSOBreakGlassConsumeIntent
	scimReconcileDryRunVersion        uint64
	scimManagedReconcileWithdrawal    *SCIMManagedReconcileWithdrawalPlan
	scimReconcileApply                *SCIMManagedReconcileApplyPlan
	scimBulkDenial                    FeatureFailureCode
	scimUserUpdate                    *SCIMUserUpdatePlan
	accountLink                       *registeredContributor
	accountUnlink                     *registeredContributor
	apiKeyVerification                *APIKeyVerificationPlan
	invitationOrigin                  *OrganizationInvitationOriginPlan
	mfaCompletion                     *MFACompletionPlan
	mfaContinuation                   *MFAContinuationPlan
	magicLinkRegistration             *MagicLinkRegistrationPlan
	passkeyRegistration               *PasskeyRegistrationPlan
	signupAcceptance                  bool
	signupCaptchaRequired             bool
	magicLinkRequestAcceptance        bool
	phoneSignupRequestAcceptance      bool
	identifierAdmission               *registeredContributor
	registry                          *contributorRegistryState
	binding                           identity.CommandBinding
	digest                            [32]byte
	contributors                      []registeredContributor
	audits                            []AuditPlan
	lifecycle                         *LifecyclePlan
	capability                        *CapabilityPlan
	accountLinkState                  *CapabilityPlan
	risk                              *RiskEvidencePlan
	counters                          *CommandCounterPlan
	captchaReplay                     bool
	captchaUse                        *CaptchaEvidencePlan
	otp                               *OTPAttemptPlan
	fingerprint                       [32]byte
	feature                           *FeatureRegistration
	subjectType                       string
	delivery                          *DeliveryPlan
	issuance                          *CapabilityIssuancePlan
}

func (r *ContributorRegistry) admitKernelPlan(binding identity.CommandBinding, fingerprint [32]byte, p CommandPlan) (*admittedKernelPlan, error) {
	return r.admitKernelPlanMode(binding, fingerprint, p, false)
}

func (r *ContributorRegistry) admitKernelPlanMode(binding identity.CommandBinding, fingerprint [32]byte, p CommandPlan, preparation bool) (*admittedKernelPlan, error) {
	// An original declaration has no final signed grant. Only the closed
	// preparation route may admit it; Begin must still reject that stage.
	if p.AccountLinkState != nil && p.Capability == nil && !preparation {
		return nil, invalidPlan()
	}
	if accountUnlinkBinding(binding) && p.CommandCounters != nil && p.Capability == nil && !preparation {
		return nil, invalidPlan()
	}
	digest, err := KernelPlanDigest(binding, fingerprint, p)
	if err != nil || digest != p.Digest {
		return nil, invalidPlan()
	}
	entries, err := r.selectContributors(p.Contributors)
	if err != nil {
		return nil, invalidPlan()
	}
	if validateDeliveryContributor(binding, p.Delivery, entries) != nil {
		return nil, invalidPlan()
	}
	if validateIssuanceContributor(binding, p.CapabilityIssuance, entries) != nil {
		return nil, invalidPlan()
	}
	for _, entry := range entries {
		if entry.descriptor == statusImpersonationDescriptor() {
			participant, ok := entry.contributor.(StatusImpersonationContributor)
			if !ok || !sameParticipant(participant, participant) || !statusImpersonationPlanSelected(binding, p) {
				return nil, invalidPlan()
			}
		}
		if entry.descriptor.Owner == "audit/postgres" {
			if _, ok := entry.contributor.(AuditContributor); !ok {
				return nil, invalidPlan()
			}
		}
		if entry.descriptor.Owner == "outbox/postgres" {
			if _, ok := entry.contributor.(LifecycleContributor); !ok {
				return nil, invalidPlan()
			}
			if p.Lifecycle != nil && p.Lifecycle.CanonicalEventID != "" {
				if !canonicalContributorSupports(entry.contributor, p) {
					return nil, invalidPlan()
				}
			}
		}
		if entry.descriptor.Owner == "capability/postgres" && entry.descriptor.ContractID == "capability.one-use" {
			if _, ok := capabilityReservationParticipant(entry.contributor); !ok {
				return nil, invalidPlan()
			}
		}
	}
	var lifecycle *LifecyclePlan
	var checker *registeredContributor
	var linkOwner *registeredContributor
	var unlinkOwner *registeredContributor
	var counters *CommandCounterPlan
	if p.CommandCounters != nil {
		if !accountLinkBinding(binding) && !accountUnlinkBinding(binding) || len(entries) != 6 {
			return nil, invalidPlan()
		}
		for _, entry := range entries {
			if _, ok := entry.contributor.(RecoveryContributor); !ok {
				return nil, invalidPlan()
			}
		}
		if accountUnlinkBinding(binding) {
			participant, ok := entries[5].contributor.(AccountUnlinkContributor)
			if !ok || !sameParticipant(participant, participant) || p.AccountLinkState != nil {
				return nil, invalidPlan()
			}
			if p.Capability == nil {
				if _, ok := participant.(AccountUnlinkPreparationContributor); !ok {
					return nil, invalidPlan()
				}
			}
			unlinkOwner = &entries[5]
		} else {
			participant, ok := entries[5].contributor.(AccountLinkContributor)
			if !ok || !sameParticipant(participant, participant) {
				return nil, invalidPlan()
			}
			if p.AccountLinkState != nil {
				if _, ok := participant.(AccountLinkPreparationContributor); !ok {
					return nil, invalidPlan()
				}
			}
			linkOwner = &entries[5]
		}
		if _, ok := entries[3].contributor.(CapabilityExecutionContributor); !ok {
			return nil, invalidPlan()
		}
		if _, ok := entries[4].contributor.(RecoveryContributor); !ok {
			return nil, invalidPlan()
		}
		copy := *p.CommandCounters
		counters = &copy
	}
	if p.IdentifierAdmission != nil {
		selected, err := r.selectContributors([]ContributorDescriptor{*p.IdentifierAdmission})
		if err != nil || len(selected) != 1 {
			return nil, invalidPlan()
		}
		participant, ok := selected[0].contributor.(IdentifierAdmissionContributor)
		if !ok || nilContributor(participant) || !sameParticipant(participant, participant) {
			return nil, invalidPlan()
		}
		checker = &selected[0]
	}
	if p.Lifecycle != nil {
		snapshot := *p.Lifecycle
		lifecycle = &snapshot
	}
	var capability *CapabilityPlan
	if p.Capability != nil {
		snapshot := *p.Capability
		capability = &snapshot
	}
	var state *CapabilityPlan
	if p.AccountLinkState != nil {
		copy := *p.AccountLinkState
		state = &copy
	}
	admitted := &admittedKernelPlan{accountLink: linkOwner, accountUnlink: unlinkOwner, accountLinkState: state, counters: counters, identifierAdmission: checker, registry: r.state, binding: binding, digest: digest, contributors: entries, audits: append([]AuditPlan(nil), p.Audits...), lifecycle: lifecycle, capability: capability, fingerprint: fingerprint, delivery: cloneDeliveryPlan(p.Delivery), issuance: cloneCapabilityIssuancePlan(p.CapabilityIssuance)}
	if counters != nil && counterAdmissionParticipant(admitted) == nil {
		return nil, invalidPlan()
	}
	return admitted, nil
}

func (p *admittedKernelPlan) belongsTo(r *ContributorRegistry) error {
	if p == nil || p.registry == nil || r == nil || r.state != p.registry {
		return invalidPlan()
	}
	return nil
}

func (p *admittedKernelPlan) bindWork(w Work) error {
	if err := w.usable(); err != nil {
		return err
	}
	if p == nil || p.registry == nil || p.registry != w.state.registry || p.binding != w.state.binding {
		return invalidPlan()
	}
	w.state.feature, w.state.subjectType = p.feature, p.subjectType
	if p.issuance != nil {
		w.state.issuance = &workIssuance{plan: cloneCapabilityIssuancePlan(p.issuance), grants: make([]capability.Grant, len(p.issuance.Grants)), staged: make([]bool, len(p.issuance.Grants))}
	}
	if p.delivery != nil {
		w.state.delivery = &workDelivery{plan: cloneDeliveryPlan(p.delivery), envelopes: make(map[uint16]DeliveryEnvelope)}
	}
	if err := bindAuditPlans(w, p.audits); err != nil {
		return err
	}
	if p.lifecycle != nil {
		if err := bindLifecyclePlan(w, p.lifecycle); err != nil {
			return w.fail(w.state.ctx, err)
		}
	}
	return nil
}

func invalidPlan() error { return identity.InvalidInputError{Field: "command_plan"} }
