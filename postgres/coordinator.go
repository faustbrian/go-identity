package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// CoordinatorConfig supplies finite primary-operation and lease budgets and
// retained fingerprint keys. Durations must be positive, at most one minute;
// LeaseDuration must be microsecond-exact. The current positive key version
// must exist in the 1..32 retained nonzero 32-byte keys. Retain old keys while
// their command claims exist. Treat keys as secrets; the constructor copies
// the map. Do not mutate caller-owned configuration during construction.
type CoordinatorConfig struct {
	MaximumDuration              time.Duration
	LeaseDuration                time.Duration
	CurrentFingerprintKeyVersion uint32
	RetainedFingerprintKeys      map[uint32][32]byte
	// QueryPolicy enables authorized primary receipt lookup. Nil disables it.
	// The policy is copied; its dependencies must support concurrent calls.
	QueryPolicy *CommandQueryPolicy
	// AdmissionPolicy separately enables trusted pre-execution primary command
	// observation, including authorized absence. Nil disables it. A QueryPolicy
	// alone never enables absence disclosure; admission grants no reservation.
	AdmissionPolicy *CommandQueryPolicy
	// FinalAuthentication enables the protected final-signin command profile.
	// Nil disables it. The copied trusted authority and namespace are never
	// selected by a request; native owner checks remain mandatory.
	FinalAuthentication *FinalAuthenticationConfig
	// TrackLifecyclePositions enables native per-user lifecycle positions. Apply
	// LifecyclePositionMigrationSource before enabling it. An export composition
	// must enable tracking on all its lifecycle writers, never a mixed cohort.
	TrackLifecyclePositions bool
	// TrackEmailVerificationHistory records actual email transition metadata
	// only for users created with this selection. Apply its history schema and
	// enable lifecycle tracking on every writer in that new-user cohort first.
	TrackEmailVerificationHistory bool
	// TrackPhoneVerificationHistory records phone transition metadata only for
	// subjects actually created with this selection. Install its empty migration
	// first and enable lifecycle positions plus this flag on every cohort writer.
	// Older users are never enrolled by a later phone mutation or export.
	TrackPhoneVerificationHistory bool
	// TrackMFAOTPLoginPreparationSubjects records the original subject of new
	// direct prepared MFA OTP sign-ins. Install and validate the direct-origin
	// attribution history first and enable this on every selected writer.
	// Existing unattributed preparations remain unattributed.
	TrackMFAOTPLoginPreparationSubjects bool
	// EraseAbortedPasswordPreparations ends the retained preparation of a
	// reset, phone reset or email-OTP reset completion or admin password set
	// in its aborted terminal write. Install
	// UserAnonymizeAbortedPasswordPreparationMigrationSource first and check
	// it with RequireAbortedPasswordPreparationErasure at composition; the
	// terminal write fails while the exemption is missing.
	EraseAbortedPasswordPreparations bool
	// RetainResetCompletionDeclarations retains the declaration of a reset,
	// phone reset or email-OTP reset completion (preparation profile 4) so
	// recovery can roll back one abandoned before its final plan attached.
	// Install CounterPreparationMigrationSource and
	// UserAnonymizeResetCompletionDeclarationMigrationSource first and check
	// them with RequireResetCompletionDeclarationRetention at composition.
	// Completions prepared without it keep profile 2 and stay unrecoverable
	// until their lease owner returns.
	RetainResetCompletionDeclarations bool
	// EraseExpiredRequestInputs erases the sealed request input of an
	// admin password set mapping in the same transaction as its
	// ExpirePreparedFeatureCommand fence. Install
	// RequestKeyExpiryInputMigrationSource first and check it with
	// RequireRequestKeyExpiryInputErasure at composition; the erasure fails
	// while the guard is missing.
	EraseExpiredRequestInputs bool
	// TrackMFAActiveTOTPPreparationSubjects records the original native session
	// subject on new direct active-TOTP step-up preparation only. Install and
	// validate direct-origin attribution first; select every active-TOTP writer.
	// It neither enables OTP tracking nor enrolls older unattributed preparation.
	TrackMFAActiveTOTPPreparationSubjects bool
	// Hooks runs application before/after hooks for the operations listed in
	// HookOperations, on the prepared-request path (request-key resolution then
	// ExecutePreparedFeature). Both or neither must be set; other operations and
	// other entry points are unchanged. See OperationHooks.
	//
	// Only the service constructor that owns a selected operation may set
	// these, on the copy it passes for its own coordinator (password/postgres
	// SignupConfig.Hooks, otp/postgres SendConfig.Hooks). Services derive many
	// coordinators from one configuration, and a coordinator whose registry
	// lacks a selected operation refuses construction; so a configuration that
	// is handed to a service, or shared between services, must leave both
	// empty. Go modules cannot hide these fields from integrators.
	Hooks          *identity.HookRunner
	HookOperations []string
}

// Format prevents diagnostic formatting from exposing fingerprint keys.
func (CoordinatorConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CoordinatorConfig(redacted)"))
}

// MarshalJSON rejects configuration serialization rather than exposing keys.
func (CoordinatorConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "coordinator_configuration"}
}

// Coordinator owns bounded command reservation transactions against a
// caller-owned primary pool and immutable registry. It starts no goroutines
// and never closes the pool. Concurrent reservations are supported. This
// incremental implementation admits creation and field-update mutation with
// required audit and lifecycle declarations. Begin, the enlisted Repository,
// Commit/Abort and the owned service compositions control execution. Recovery
// supports conservative creation/profile reconciliation; other recovery profiles
// and deadline alerting remain under development. Reservation is
// bookkeeping, never proof of a user mutation or audit/outbox persistence.
type Coordinator struct {
	pool                              *database.Pool
	registry                          *ContributorRegistry
	maximumDuration, leaseDuration    time.Duration
	keys                              claimKeys
	queryPolicy                       *CommandQueryPolicy
	admissionPolicy                   *CommandQueryPolicy
	commandRead                       func(context.Context, identity.CommandID) (commandObservation, error)
	finalAuthentication               *FinalAuthenticationConfig
	requestKeys                       *RequestKeyConfig
	canonicalRequestMethod            string
	canonicalSCIMBulk                 bool
	trackLifecyclePositions           bool
	trackEmailVerificationHistory     bool
	trackPhoneVerificationHistory     bool
	trackMFAOTPLoginSubjects          bool
	eraseAbortedPasswordPreparations  bool
	retainResetCompletionDeclarations bool
	eraseExpiredRequestInputs         bool
	trackMFAActiveTOTPSubjects        bool
	requestKeyBegin                   func(context.Context) (pgx.Tx, error)
	preparationCommit                 func(context.Context, pgx.Tx) error
	// preparationObserved is a nil-by-default test seam that runs between the
	// request-preparation recovery observation and its mapping read.
	preparationObserved func(context.Context)
	hooks               *operationHooks
}

// Format prevents diagnostics from exposing retained keys and pool settings.
func (Coordinator) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.Coordinator(redacted)"))
}

// MarshalJSON rejects serialization of runtime composition and secret keys.
func (Coordinator) MarshalJSON() ([]byte, error) { return nil, coordinatorError() }

// NewCoordinator validates and copies composition without I/O. Migrate the
// primary database before reservation. Registry implementations are trusted
// typed adapters; no contributor method or caller callback runs here. Registered
// capability reservation phases run only in coordinator-owned reservation
// transactions. Invalid configuration returns a redacted error.
// Capability issuance to a user subject stays refused, as
// identity.UnavailableError, until ResolveIssuancePrivacy has registered this
// coordinator's pool; a host that composes coordinators without Reference
// startup must make that call itself.
func NewCoordinator(pool *database.Pool, registry *ContributorRegistry, config CoordinatorConfig) (*Coordinator, error) {
	if pool == nil || pool.Raw() == nil || registry == nil || registry.state == nil || !validCoordinatorConfig(config) {
		return nil, coordinatorError()
	}
	keys := claimKeys{current: config.CurrentFingerprintKeyVersion, retained: make(map[uint32][32]byte, len(config.RetainedFingerprintKeys))}
	for version, key := range config.RetainedFingerprintKeys {
		keys.retained[version] = key
	}
	c := &Coordinator{pool: pool, registry: &ContributorRegistry{state: registry.state}, maximumDuration: config.MaximumDuration, leaseDuration: config.LeaseDuration, keys: keys, trackLifecyclePositions: config.TrackLifecyclePositions}
	hooks, err := newOperationHooks(config.Hooks, config.HookOperations)
	if err != nil {
		return nil, err
	}
	if err := hooks.validate(c.registry); err != nil {
		return nil, err
	}
	c.hooks = hooks
	if config.TrackEmailVerificationHistory && !config.TrackLifecyclePositions {
		return nil, coordinatorError()
	}
	c.trackEmailVerificationHistory = config.TrackEmailVerificationHistory
	if config.TrackPhoneVerificationHistory && !config.TrackLifecyclePositions {
		return nil, coordinatorError()
	}
	c.trackPhoneVerificationHistory = config.TrackPhoneVerificationHistory
	c.trackMFAOTPLoginSubjects = config.TrackMFAOTPLoginPreparationSubjects
	c.eraseAbortedPasswordPreparations = config.EraseAbortedPasswordPreparations
	c.retainResetCompletionDeclarations = config.RetainResetCompletionDeclarations
	c.eraseExpiredRequestInputs = config.EraseExpiredRequestInputs
	c.trackMFAActiveTOTPSubjects = config.TrackMFAActiveTOTPPreparationSubjects
	if config.FinalAuthentication != nil {
		if config.FinalAuthentication.Authority == nil || !queryScopeText(config.FinalAuthentication.Namespace) {
			return nil, coordinatorError()
		}
		copy := *config.FinalAuthentication
		c.finalAuthentication = &copy
	}
	if config.QueryPolicy != nil {
		if !validCommandQueryPolicy(*config.QueryPolicy) {
			return nil, coordinatorError()
		}
		policy := *config.QueryPolicy
		c.queryPolicy = &policy
		c.commandRead = c.readCommand
	}
	if config.AdmissionPolicy != nil {
		if !validCommandQueryPolicy(*config.AdmissionPolicy) {
			return nil, coordinatorError()
		}
		policy := *config.AdmissionPolicy
		c.admissionPolicy = &policy
		c.commandRead = c.readCommand
	}
	return c, nil
}

// NewCoordinatorWithRequestKeys opts into pre-preparation retry correlation
// without changing the existing CoordinatorConfig contract. It validates and
// copies both configurations without I/O or callbacks. The pool remains caller
// owned; dependencies must support concurrent bounded calls. Install the optional
// request-key migration before ResolveRequestKey. Invalid configuration returns
// a redacted error. NewCoordinator alone keeps request correlation disabled.
// Capability issuance to a user subject stays refused, as
// identity.UnavailableError, until ResolveIssuancePrivacy has registered this
// coordinator's pool; a host that composes coordinators without Reference
// startup must make that call itself.
func NewCoordinatorWithRequestKeys(pool *database.Pool, registry *ContributorRegistry, config CoordinatorConfig, requestKeys RequestKeyConfig) (*Coordinator, error) {
	if !validRequestKeyConfig(requestKeys) {
		return nil, coordinatorError()
	}
	c, err := NewCoordinator(pool, registry, config)
	if err != nil {
		return nil, err
	}
	c.requestKeys = &requestKeys
	return c, nil
}

// Reservation is opaque, generation-bound ownership from a proven durable
// reservation commit. Copies share the private snapshot and single-use state.
// It grants no Work, SQL, closure or independently usable execution authority;
// zero is invalid. It cannot be serialized and diagnostics are redacted.
// Begin consumes it once, including a failed admitted attempt. Retain it only
// for the owning Coordinator; it is not authority to renew the lease.
type Reservation struct{ state *reservationState }

type reservationState struct {
	coordinator      *Coordinator
	request          claimRequest
	executionRequest *claimRequest
	preparation      *retainedFeaturePreparation
	plan             *admittedKernelPlan
	journal          journalReservation
	owner            [16]byte
	started          atomic.Bool
	authentication   *authenticatedCommand
}

// Format hides command, tenant, lease owner and retained private command data.
func (Reservation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.Reservation(redacted)"))
}

// MarshalJSON rejects serialization of opaque reservation ownership.
func (Reservation) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "reservation"}
}

// PrepareCommandPlan checks the exact typed command binding and registry,
// computes the current-key fingerprint and returns an owned plan snapshot.
// The supplied Digest is replaced. It performs no I/O, reserves nothing and
// supplies no authorization: the identity service must authorize and prepare
// the command before calling the trusted composition adapter.
// Feature commands can prepare their exact registered schema, ordered mandatory
// contributors, bounded audit slots and lifecycle declaration. Historical v1
// plans are structural-only. Native v2 plans additionally validate every native
// field/security action through the typed owner before reservation; preparation
// itself produces no execution handle. Event declarations alone do not prove
// native policy completeness.
// Identifier intent may prepare an exact typed capability reservation plan; other unsupported
// one-time/cascade profiles fail before SQL. Domain Begin for capability-bearing
// plans remains disabled until the complete workflow phases exist. Mutating
// returned slices affects only that caller's plan; do not mutate inputs during
// the call. A replay is rebound to its stored retained-key fingerprint inside
// ReserveCommand, never assigned a new fingerprint after key rotation.
func (c *Coordinator) PrepareCommandPlan(binding identity.CommandBinding, command identity.Command, plan CommandPlan) (CommandPlan, error) {
	if binding.OperationID == SessionTransferConsumeRegistration().Operation.OperationID || binding.OperationID == sessionBearerIssueID || oauthReauthenticationPreparationOnly(binding.OperationID) {
		return CommandPlan{}, invalidPlan()
	}
	_, snapshot, _, err := c.prepare(binding, command, plan)
	return snapshot, err
}

func (c *Coordinator) prepare(binding identity.CommandBinding, command identity.Command, plan CommandPlan) (claimRequest, CommandPlan, *admittedKernelPlan, error) {
	if c == nil || c.registry == nil || c.registry.state == nil || c.keys.current == 0 {
		return claimRequest{}, CommandPlan{}, nil, coordinatorError()
	}
	if !canonicalLifecycleCommandMatches(command, plan) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	// Original password custody is only generation input. Ordinary reservation
	// must never turn it into domain authority before a verifier is generated.
	if _, ok := command.PasswordSignupInputFeature(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if _, ok := command.PasswordResetInputFeature(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if _, input := command.RequiredPasswordChangeInputFeature(); input {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	// Compound phone recovery cannot use generic execution to omit capability,
	// phone OTP, independent TOTP or risk finalization. Its dedicated consuming
	// transaction must be selected explicitly before this custody can execute.
	if _, ok := command.PhonePasswordResetInputFeature(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if _, ok := command.PhonePasswordResetFeature(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	// This prerequisite binds custody and declaration only. The selected
	// password/browser/factor execution bridge is not a generic reset fallback.
	if _, ok := command.OTPPasswordResetInputFeature(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if _, ok := command.OTPPasswordResetFeature(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	// Initial-password custody must enlist the consuming OTP owner; generic
	// preparation cannot omit its code, source session or finalization.
	if _, ok := command.PasswordFirstSetFeature(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if plan.OTP != nil {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	// Generic execution cannot count attempts, reserve or atomically consume
	// opaque codes. Keep every admission route closed until native OTP phases
	// own those transitions; mere structural contributor registration is not
	// permission to discard custody or execute a one-time workflow.
	if _, ok := command.OneTimeCode(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if _, ok := command.RecoveryCode(); ok {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	// Bound new caller-owned custody declarations before snapshot allocation.
	if plan.Delivery != nil && !validDeliveryPlan(plan.Delivery) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if plan.CapabilityIssuance != nil && !validCapabilityIssuancePlan(plan.CapabilityIssuance) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if spec, ok := commandFeature(command); ok {
		if plan.IdentifierAdmission != nil {
			return claimRequest{}, CommandPlan{}, nil, invalidPlan()
		}
		return c.prepareFeature(binding, command, spec, plan)
	}
	if _, _, ok := command.AccountLinkCounterCommand(); ok {
		return c.prepareAccountLink(binding, command, plan)
	}
	if _, _, ok := command.AccountUnlinkCounterCommand(); ok {
		return c.prepareAccountUnlink(binding, command, plan)
	}
	if plan.Feature != nil || plan.SCIMBulkDenial != 0 || plan.RiskEvidence != nil || plan.CommandCounters != nil || plan.CaptchaEvidence != nil || plan.CaptchaReplayReservation {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	// No proof/cascade declaration is inferred from a contributor name. Those
	// command profiles need their typed reservation phases before admission.
	probe := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Microsecond}
	proofReservation := capabilityReservationCommand(command, plan)
	count := 3
	if isStatus(command) && statusImpersonationPlanSelected(binding, plan) {
		count++
	}
	if proofReservation {
		count++
	}
	if plan.Delivery != nil {
		count++
	}
	if plan.CapabilityIssuance != nil {
		count++
	}
	if !isCreation(command) && !isProfile(command) && !isUpdate(command) && !isStatus(command) && !proofReservation || plan.Capability != nil && !proofReservation || plan.Lifecycle == nil || len(plan.Contributors) != count || len(plan.Audits) != 1 || probe.Validate() != nil {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if spec, ok := command.UpdateProfile(); ok && (plan.Lifecycle.BeforeVersion != spec.ExpectedVersion || plan.Lifecycle.AfterVersion != spec.ExpectedVersion+1) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if spec, ok := command.UpdateUser(); ok && (plan.Lifecycle.BeforeVersion != spec.ExpectedVersion || plan.Lifecycle.AfterVersion != spec.ExpectedVersion+1) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if spec, ok := command.UserStatus(); ok && (plan.Lifecycle.BeforeVersion != spec.ExpectedVersion || plan.Lifecycle.AfterVersion != spec.ExpectedVersion+1) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	q, err := prepareClaim(command, c.keys.retained[c.keys.current])
	if err != nil {
		return claimRequest{}, CommandPlan{}, nil, err
	}
	if !validClaim(q, c.keys) || !bytes.Equal(q.safeFields, cborMap(commandScope(binding))) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	snapshot := CommandPlan{Contributors: append([]ContributorDescriptor(nil), plan.Contributors...), Audits: append([]AuditPlan(nil), plan.Audits...)}
	snapshot.MagicLinkRegistration = cloneMagicLinkRegistrationPlan(plan.MagicLinkRegistration)
	snapshot.PasskeyRegistration = clonePasskeyRegistrationPlan(plan.PasskeyRegistration)
	if plan.IdentifierAdmission != nil {
		d := *plan.IdentifierAdmission
		snapshot.IdentifierAdmission = &d
	}
	snapshot.Delivery = cloneDeliveryPlan(plan.Delivery)
	snapshot.CapabilityIssuance = cloneCapabilityIssuancePlan(plan.CapabilityIssuance)
	lifecycle := *plan.Lifecycle
	snapshot.Lifecycle = &lifecycle
	if plan.Capability != nil {
		capability := *plan.Capability
		snapshot.Capability = &capability
	}
	fingerprint := claimFingerprint(c.keys.retained[c.keys.current], q.canonical)
	snapshot.Digest, err = KernelPlanDigest(binding, fingerprint, snapshot)
	if err != nil {
		return claimRequest{}, CommandPlan{}, nil, err
	}
	admitted, err := c.registry.admitKernelPlan(binding, fingerprint, snapshot)
	if err != nil {
		return claimRequest{}, CommandPlan{}, nil, err
	}
	return q, snapshot, admitted, nil
}

// ReserveCommand atomically locks the global ID claim before the scoped
// journal, freezes the complete supported plan and establishes a new or
// expired generation lease. A successful new reservation returns an opaque
// value plus InProgress, never Committed. Live replay returns zero reservation
// and bounded InProgress; exact terminal replay returns its historical receipt,
// not fresh authority. Changed scope/intent/plan returns Conflict. Missing keys,
// historical NULL plans or corrupt history fail closed. Invalid/pre-observation
// or proven-rollback failures return a zero result, not a fabricated durable
// NotCommitted. Any commit-attempt failure or unproven rollback returns Unknown
// with zero reservation; no automatic retry or local rollback after commit.
// Earlier caller deadlines win. All driver diagnostics are redacted. This
// phase performs no domain mutation or capability use. A typed capability
// reservation or exact predecessor rebind commits with the claim/journal, or
// every prefix rolls back together. Contributor errors, panic, unfinished rows
// or cancellation return no ownership. Invocation aliases expire before commit.
// It grants no
// proof that required audit/outbox effects have been written.
// Protected counter declarations invoke their registered native reservation
// phase. A denial commits its attempt with failure audit and an aborted receipt,
// returns NotCommitted for the domain plus ForbiddenError, and grants no handle.
// Matching terminal replay returns the recorded result without another charge.
func (c *Coordinator) ReserveCommand(ctx context.Context, binding identity.CommandBinding, command identity.Command, plan CommandPlan) (Reservation, identity.CommandResult, error) {
	if binding.OperationID == identity.DeletionRequestOperation || binding.OperationID == identity.DeletionConfirmOperation || isDeletion(command) {
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if ctx == nil {
		return Reservation{}, identity.CommandResult{}, coordinatorError()
	}
	if binding.OperationID == identity.GlobalAuthorityAdvanceOperation || isGlobalAuthorityAdvance(command) {
		// Only the selected deployment operator composition may reserve this
		// kernel command. A caller-supplied plan is not a platform grant.
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if binding.OperationID == identity.UserAnonymizeOperation || isUserAnonymize(command) {
		// Only the selected administrative owner may reserve after authenticating
		// the original password/session custody. The lifecycle declaration alone
		// cannot create a destructive command's journal state.
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	// These native browser paths must pass gated preparation before obtaining
	// Work. A caller-supplied plan cannot substitute for original admission.
	if plan.SignupCaptchaRequired || resetRequestCaptchaSelected(plan) || magicLinkRequestCaptchaSelected(plan) || otpSendCaptchaSelected(plan) || plan.CaptchaEvidence != nil && plan.Feature != nil && captchaSignupOperation(plan.Feature.Operation) {
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if binding.OperationID == SessionTransferConsumeRegistration().Operation.OperationID || binding.OperationID == sessionBearerIssueID {
		// The prepared attachment owns this reservation. The ordinary entry
		// point would commit a capability reservation without the frozen child.
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if binding.OperationID == oauthProxyStartPurpose || binding.OperationID == oauthProxyForwardPurpose || binding.OperationID == ssoSAMLSigninPurpose || binding.OperationID == ssoSAMLIDPConfirmationPurpose || binding.OperationID == oneTapStartPurpose {
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if oauthReauthenticationPreparationOnly(binding.OperationID) {
		// Only acknowledged original preparation can admit generation or reserve
		// the original one-use state for these two operations.
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if authenticatedOperation(binding) {
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if (isFeature(command) || plan.Feature != nil) && plan.SubjectType == "" {
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	q, snapshot, prepared, err := c.prepare(binding, command, plan)
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	if snapshot.Digest != plan.Digest {
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	if q.feature != nil && prepared == nil {
		return Reservation{}, identity.CommandResult{}, invalidPlan()
	}
	return c.reservePreparedCommand(ctx, binding, command, q, snapshot, prepared, nil)
}

func (c *Coordinator) reservePreparedCommand(ctx context.Context, binding identity.CommandBinding, command identity.Command, q claimRequest, snapshot CommandPlan, prepared *admittedKernelPlan, authentication *authenticatedCommand) (Reservation, identity.CommandResult, error) {
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return Reservation{}, identity.CommandResult{}, readFailure(bounded, err)
	}
	if c.pool == nil || c.pool.Raw() == nil {
		return Reservation{}, identity.CommandResult{}, coordinatorError()
	}
	var owner [16]byte
	if _, err := rand.Read(owner[:]); err != nil || owner == ([16]byte{}) {
		return Reservation{}, identity.CommandResult{}, identity.UnavailableError{}
	}
	tx, err := c.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return Reservation{}, identity.CommandResult{}, readFailure(bounded, err)
	}
	disposition, err := lockCommandClaim(bounded, tx, q, c.keys)
	if err != nil {
		return c.failedReservation(tx, binding, identity.CommandResult{}, err)
	}
	if disposition == claimConflict {
		return c.failedReservation(tx, binding, featureOutcome(binding, q.feature, identity.CommitOutcomeConflict, 0), identity.ConflictError{})
	}
	journal, err := reserveJournal(bounded, tx, q, disposition, owner, c.leaseDuration)
	if err != nil {
		return c.failedReservation(tx, binding, identity.CommandResult{}, err)
	}
	// A pending plan comes from a preparation lane's start, which no
	// operation this lane admits is known to share a command with, or from a
	// legacy row reserved before plans were stored. It answers like the
	// counted lane rather than reaching freezePlan's missing-plan
	// Unavailable; once the lease lapses, freezePlan decides.
	if journal.disposition == journalBusy {
		pending, err := planPending(bounded, tx, q)
		if err != nil {
			//glippy:ignore callee-drops-context -- failedReservation must survive caller cancellation and bounds its rollback with maximumDuration.
			return c.failedReservation(tx, binding, identity.CommandResult{}, err)
		}
		if pending {
			//glippy:ignore callee-drops-context -- failedReservation must survive caller cancellation and bounds its rollback with maximumDuration.
			return c.failedReservation(tx, binding, featureOutcome(binding, q.feature, identity.CommitOutcomeInProgress, journal.retryAfter), nil)
		}
	}
	admitted, err := c.freezePlan(bounded, tx, binding, q, disposition, snapshot)
	if err != nil {
		result := identity.CommandResult{}
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			result = featureOutcome(binding, q.feature, identity.CommitOutcomeConflict, 0)
		}
		return c.failedReservation(tx, binding, result, err)
	}
	if journal.disposition == journalBusy || journal.disposition == journalTerminal {
		result := featureOutcome(binding, q.feature, identity.CommitOutcomeInProgress, journal.retryAfter)
		if journal.result != nil {
			result = *journal.result
		}
		if journal.disposition == journalTerminal {
			if (admitted.scimBulkDenial != 0 || scimBulkDenialCode(journal.failureCode)) && admitted.scimBulkDenial != journal.failureCode {
				return c.failedReservation(tx, binding, featureOutcome(binding, q.feature, identity.CommitOutcomeUnknown, 0), identity.UnavailableError{})
			}
			changed, err := c.reconcileSCIMBulkChildFailure(bounded, tx, admitted, result, journal.failureCode)
			if err != nil {
				return c.failedReservation(tx, binding, featureOutcome(binding, q.feature, identity.CommitOutcomeUnknown, 0), err)
			}
			if !changed {
				changed, err = c.reconcileSCIMBulkDependency(bounded, tx, admitted, result)
				if err != nil {
					return c.failedReservation(tx, binding, featureOutcome(binding, q.feature, identity.CommitOutcomeUnknown, 0), err)
				}
			}
			if changed {
				if err := tx.Commit(bounded); err != nil {
					return Reservation{}, featureOutcome(binding, q.feature, identity.CommitOutcomeUnknown, 0), readFailure(bounded, err)
				}
				return Reservation{}, result, featureFailureError(journal.failureCode)
			}
		}
		return c.failedReservation(tx, binding, result, featureFailureError(journal.failureCode))
	}
	if authentication != nil {
		var now time.Time
		if err := tx.QueryRow(bounded, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return c.failedReservation(tx, binding, identity.CommandResult{}, readFailure(bounded, err))
		}
		if err := c.validateOriginalAuthentication(binding, authentication, now); err != nil {
			return c.failedReservation(tx, binding, identity.CommandResult{}, err)
		}
	}
	denied, err := c.reserveCommandCounters(bounded, tx, command, q, admitted, journal, owner)
	if err != nil {
		//glippy:ignore callee-drops-context -- failedReservation must survive caller cancellation and bounds its rollback with maximumDuration.
		return c.failedReservation(tx, binding, counterFailureResult(identity.CommandResult{}, binding, q.feature, err), err)
	}
	if err = c.reserveRisk(bounded, tx, q, admitted, journal, owner); err != nil {
		return c.failedReservation(tx, binding, identity.CommandResult{}, err)
	}
	if err = c.reserveCaptchaReplay(bounded, tx, command, q, admitted, journal, owner); err != nil {
		return c.failedReservation(tx, binding, identity.CommandResult{}, err)
	}
	// Counter denial already staged its charge/audit and terminal receipt.
	// Never reserve one-use evidence after that terminal decision.
	if !denied {
		if err = c.reserveCaptchaUse(bounded, tx, command, q, admitted, journal, owner); err != nil {
			return c.failedReservation(tx, binding, identity.CommandResult{}, err)
		}
	}
	if !denied {
		if err = c.reserveCapability(bounded, tx, q, admitted, journal, owner); err != nil {
			return c.failedReservation(tx, binding, identity.CommandResult{}, err)
		}
	}
	if !denied {
		if err = c.reserveOTP(bounded, tx, command, q, admitted, journal, owner); err != nil {
			return c.failedReservation(tx, binding, identity.CommandResult{}, err)
		}
	}
	// Commit owns closure after it begins. Even a driver-classified failure is
	// Unknown at this API; authoritative scoped recovery must resolve it later.
	if err = tx.Commit(bounded); err != nil {
		return Reservation{}, featureOutcome(binding, q.feature, identity.CommitOutcomeUnknown, 0), readFailure(bounded, err)
	}
	if denied {
		return Reservation{}, featureOutcome(binding, q.feature, identity.CommitOutcomeNotCommitted, 0), identity.ForbiddenError{}
	}
	state := &reservationState{coordinator: c, request: q, plan: admitted, journal: journal, owner: owner, authentication: authentication}
	return Reservation{state: state}, featureOutcome(binding, q.feature, identity.CommitOutcomeInProgress, c.leaseDuration), nil
}

func (c *Coordinator) freezePlan(ctx context.Context, tx pgx.Tx, binding identity.CommandBinding, q claimRequest, d claimDisposition, p CommandPlan) (*admittedKernelPlan, error) {
	return c.freezePlanMode(ctx, tx, binding, q, d, p, false)
}

func (c *Coordinator) freezePlanMode(ctx context.Context, tx pgx.Tx, binding identity.CommandBinding, q claimRequest, d claimDisposition, p CommandPlan, preparation bool) (*admittedKernelPlan, error) {
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var fingerprint []byte
	if err := tx.QueryRow(ctx, `SELECT fingerprint FROM identity.identity_command_id_claims WHERE command_id=$1`, id).Scan(&fingerprint); err != nil {
		return nil, readFailure(ctx, err)
	}
	if len(fingerprint) != 32 {
		return nil, identity.UnavailableError{}
	}
	var retained [32]byte
	copy(retained[:], fingerprint)
	encoded, err := encodeKernelPlan(binding, retained, p)
	if p.Feature != nil {
		encoded, err = encodeFeaturePlan(binding, retained, p)
	}
	if err != nil || len(encoded) > 65536 {
		return nil, invalidPlan()
	}
	p.Digest = sha256.Sum256(encoded)
	var admitted *admittedKernelPlan
	if p.Feature != nil {
		admitted, err = c.registry.admitFeaturePlanMode(binding, retained, p, preparation)
	} else {
		admitted, err = c.registry.admitKernelPlanMode(binding, retained, p, preparation)
	}
	if err != nil {
		return nil, err
	}
	if d == claimNew {
		tag, err := tx.Exec(ctx, `UPDATE identity.commands SET command_plan=$4 WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND command_plan IS NULL`, id, string(q.tenant), q.purpose, encoded)
		if err != nil {
			return nil, readFailure(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return nil, identity.UnavailableError{}
		}
	} else {
		var stored []byte
		if err := tx.QueryRow(ctx, `SELECT command_plan FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, id, string(q.tenant), q.purpose).Scan(&stored); err != nil {
			return nil, readFailure(ctx, err)
		}
		if len(stored) == 0 {
			return nil, identity.UnavailableError{}
		}
		if !bytes.Equal(stored, encoded) {
			if d != claimReplay {
				return nil, identity.ConflictError{}
			}
			legacy, ok := frozenLegacyMagicLinkPlan(binding, retained, p, stored)
			if !ok {
				return nil, identity.ConflictError{}
			}
			return c.registry.admitFeaturePlanMode(binding, retained, legacy, preparation)
		}
	}
	return admitted, nil
}

// planPending reports whether a command's plan is not attached yet: the
// journal's live owner is still preparing it. A duplicate then waits for that
// owner instead of comparing its payload against a plan that does not exist;
// once the plan is frozen, the comparison decides as before.
func planPending(ctx context.Context, tx pgx.Tx, q claimRequest) (bool, error) {
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT command_plan IS NULL FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, id, string(q.tenant), q.purpose).Scan(&pending); err != nil {
		return false, readFailure(ctx, err)
	}
	return pending, nil
}

// An upgraded magic-link writer may restore preparation captured before the
// recipient class existed. Reuse an already attached legacy plan only if
// omitting the new field reproduces every byte of that plan. The admitted
// digest and class then remain those of the original, not the new proposal.
func frozenLegacyMagicLinkPlan(binding identity.CommandBinding, fingerprint [32]byte, proposed CommandPlan, stored []byte) (CommandPlan, bool) {
	if proposed.Feature == nil || !magicLinkRequestOperation(proposed.Feature.Operation) || proposed.CapabilityIssuance == nil ||
		proposed.CapabilityIssuance.MagicLinkRecipientClass == MagicLinkRecipientClassUnspecified {
		return CommandPlan{}, false
	}
	legacy := proposed
	legacy.CapabilityIssuance = cloneCapabilityIssuancePlan(proposed.CapabilityIssuance)
	legacy.CapabilityIssuance.MagicLinkRecipientClass = MagicLinkRecipientClassUnspecified
	wire, err := encodeFeaturePlan(binding, fingerprint, legacy)
	if err != nil || !bytes.Equal(stored, wire) {
		return CommandPlan{}, false
	}
	legacy.Digest = sha256.Sum256(wire)
	return legacy, true
}

func (c *Coordinator) failedReservation(tx pgx.Tx, binding identity.CommandBinding, result identity.CommandResult, cause error) (Reservation, identity.CommandResult, error) {
	cleanup, stop := context.WithTimeout(context.Background(), c.maximumDuration)
	defer stop()
	if err := tx.Rollback(cleanup); err != nil {
		var feature *identity.FeatureOperation
		if result.Feature != nil {
			feature = &result.Feature.Operation
		} else if c.registry != nil && c.registry.state != nil {
			for _, registered := range c.registry.state.features {
				if binding.ValidateFor(registered.Operation) == nil {
					copy := registered.Operation
					feature = &copy
					break
				}
			}
		}
		return Reservation{}, featureOutcome(binding, feature, identity.CommitOutcomeUnknown, 0), identity.UnavailableError{}
	}
	return Reservation{}, result, cause
}

func validCoordinatorConfig(c CoordinatorConfig) bool {
	if c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || c.LeaseDuration < time.Microsecond || c.LeaseDuration > time.Minute || c.LeaseDuration%time.Microsecond != 0 || c.CurrentFingerprintKeyVersion == 0 || len(c.RetainedFingerprintKeys) == 0 || len(c.RetainedFingerprintKeys) > 32 {
		return false
	}
	if _, ok := c.RetainedFingerprintKeys[c.CurrentFingerprintKeyVersion]; !ok {
		return false
	}
	for version, key := range c.RetainedFingerprintKeys {
		if version == 0 || key == ([32]byte{}) {
			return false
		}
	}
	return true
}

func coordinatorError() error { return identity.InvalidInputError{Field: "coordinator_configuration"} }
