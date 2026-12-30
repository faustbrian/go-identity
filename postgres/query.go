package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// CommandQueryPolicy enables receipt disclosure using the existing policy
// service, not historical grants. PolicyVersion must be positive; Authorization
// and Clock must be nonnil, concurrency-safe and bounded. Authorization runs
// before SQL and must honor cancellation. Neither dependency runs in an open
// transaction. The constructor copies configuration; caller-owned services
// must retain their immutable revision contract for this Coordinator's lifetime.
type CommandQueryPolicy struct {
	Authorization authorization.Service
	Clock         clock.Clock
	PolicyVersion uint64
	// tenantLifecycleDecisionTenant is set only by TenantLifecycleExecutor on
	// its own copy. Tenant disable/restore decisions are evaluated in this
	// control-plane tenant; an unset value denies those operations.
	tenantLifecycleDecisionTenant identity.TenantID
}

// Format hides runtime policy dependencies in diagnostic formatting.
func (CommandQueryPolicy) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("postgres.CommandQueryPolicy(redacted)"))
}

// MarshalJSON rejects serialization of runtime policy composition.
func (CommandQueryPolicy) MarshalJSON() ([]byte, error) { return nil, coordinatorError() }

func validCommandQueryPolicy(p CommandQueryPolicy) bool {
	return p.PolicyVersion > 0 && !nilQueryDependency(p.Authorization) && !nilQueryDependency(p.Clock)
}

func nilQueryDependency(value any) bool {
	if value == nil {
		return true
	}
	r := reflect.ValueOf(value)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}

type commandObservation struct {
	tenant, purpose       string
	scope                 []byte
	fingerprint           []byte
	fingerprintKeyVersion int64
	retired               bool
	state                 *string
	until                 *time.Time
	now                   time.Time
	resultVersion         *int32
	class                 *string
	result, plan          []byte
	preparationProfile    *int16
	declaration           []byte
	scimApplyGeneration   *string

	totpUnattachedAuthenticated bool
}

// CommandRecord is a safe historical command observation. It contains scope,
// outcome and bounded retry delay only: no replayed user/profile values,
// credential/account payload, audit record or contributor authority. Historical
// bindings are correlation, not current authorization or credential freshness.
// The zero value is invalid. Values are immutable copies safe for concurrent
// reads; successful lookup may accompany a classified terminal failure error.
type CommandRecord struct {
	Binding    identity.CommandBinding
	Outcome    identity.CommitOutcome
	RetryAfter time.Duration
	// Feature preserves the exact historical schema for feature-owned commands.
	// Nil denotes a kernel command. This owned scalar copy contains no native
	// receipt, current authority, contributor handle or feature result payload.
	Feature *identity.FeatureOperation
}

// Validate checks the closed public observation shape, not authority or proof
// that storage was read. Committed/NotCommitted have no retry delay; InProgress
// has a positive delay at most one minute. Unknown is not a primary observation.
func (r CommandRecord) Validate() error {
	probe := identity.CommandResult{Binding: r.Binding, Outcome: identity.CommitOutcomeNotCommitted}
	if r.Feature != nil {
		probe.Feature = &identity.FeatureReceipt{Operation: *r.Feature}
	}
	valid := probe.Validate() == nil
	switch r.Outcome {
	case identity.CommitOutcomeCommitted, identity.CommitOutcomeNotCommitted:
		valid = valid && r.RetryAfter == 0
	case identity.CommitOutcomeInProgress:
		valid = valid && r.RetryAfter > 0 && r.RetryAfter <= time.Minute
	default:
		valid = false
	}
	if !valid {
		return identity.InvalidInputError{Field: "command_record"}
	}
	return nil
}

const retainedCommandObservationSQL = `SELECT coalesce(c.tenant_id::text,''),coalesce(c.purpose,''),c.safe_fields,c.retired,
j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,j.result,j.command_plan,c.fingerprint,coalesce(c.fingerprint_key_version,0)
FROM identity.identity_command_id_claims c LEFT JOIN identity.commands j
ON j.command_id=c.command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose
WHERE c.command_id=$1`

func (o *commandObservation) scan(scan func(...any) error) error {
	// Work accepts a nullable 64-bit destination, not **int32. PostgreSQL's
	// result_version is int4; check before narrowing the shared observation.
	var version *int64
	if err := scan(&o.tenant, &o.purpose, &o.scope, &o.retired, &o.state, &o.until, &o.now,
		&version, &o.class, &o.result, &o.plan, &o.fingerprint, &o.fingerprintKeyVersion); err != nil {
		return err
	}
	o.resultVersion = nil
	if version != nil {
		narrow := int32(*version)
		if int64(narrow) != *version {
			return identity.UnavailableError{}
		}
		o.resultVersion = &narrow
	}
	return nil
}

func (c *Coordinator) readCommand(ctx context.Context, id identity.CommandID) (commandObservation, error) {
	return readCommandFrom(ctx, c.pool.Raw(), id)
}

// readCommandFrom observes one command through reader, so a caller can place
// the observation inside the same snapshot as its later reads.
func readCommandFrom(ctx context.Context, reader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id identity.CommandID) (commandObservation, error) {
	key, _ := base64.RawURLEncoding.DecodeString(string(id))
	var observed commandObservation
	err := observed.scan(reader.QueryRow(ctx, retainedCommandObservationSQL, key).Scan)
	if err == nil {
		err = readObservedCounterPreparation(ctx, reader, key, &observed)
	}
	if err == nil {
		err = readObservedSCIMApplyGeneration(ctx, reader, key, &observed)
	}
	return observed, err
}

// Preparation columns are opt-in migrations. Only these closed commands'
// unattached branch reads them; ordinary kernel/history queries need no feature
// schema. The second read must match the first immutable claim and journal
// snapshot. A concurrent attachment causes retry, never false noncommit proof.
func readObservedCounterPreparation(ctx context.Context, reader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id []byte, observed *commandObservation) (err error) {
	defer func() {
		// The primary claim already exists. Losing this second snapshot to
		// attachment/lease movement is uncertainty, never global absence.
		if errors.Is(err, pgx.ErrNoRows) {
			err = identity.UnavailableError{}
		}
	}()
	binding, feature, err := decodeObservedScope(observed.scope)
	if err == nil && observed.plan == nil && feature != nil && isAPIKeyVerificationOperation(*feature) && observed.state != nil && *observed.state == "pending" && observed.until != nil {
		// API-key preparations have no counters or declaration column. Read
		// only their existing original-output profile, preserving compatibility
		// with compositions that installed PreparationMigrationSource alone.
		return reader.QueryRow(ctx, `SELECT j.preparation_profile
FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id)
WHERE c.command_id=$1 AND c.tenant_id=$2 AND c.purpose=$3 AND c.safe_fields=$4 AND c.fingerprint=$5
AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose AND j.command_plan IS NULL AND j.state=$6 AND j.lease_until=$7`, id, observed.tenant, observed.purpose, observed.scope, observed.fingerprint, *observed.state, *observed.until).Scan(&observed.preparationProfile)
	}
	refreshPending := observed.state != nil && *observed.state == "pending" &&
		oauthProviderRefreshPreparationClaim(claimRequest{purpose: observed.purpose, feature: feature})
	relayIssue := ssoSAMLLogoutRelayIssueClaim(claimRequest{purpose: observed.purpose, feature: feature})
	transfer := feature != nil && (*feature == SessionTransferGenerateRegistration().Operation || *feature == SessionTransferConsumeRegistration().Operation)
	bearer := feature != nil && (*feature == SessionBearerAuthorizeRegistration().Operation || *feature == SessionBearerIssueRegistration().Operation)
	resetCaptcha := feature != nil && *feature == PasswordResetRequestCaptchaOperation()
	trustedDevice := feature != nil && feature.OperationID == "identity.mfa.trusted-device-use" && mfaCompletionOperation(*feature)
	passwordChange := feature != nil && passwordChangePreparationOperation(*feature)
	selected := refreshPending || relayIssue || transfer || bearer || resetCaptcha || trustedDevice || passwordChange || feature == nil && (accountLinkBinding(binding) || accountUnlinkBinding(binding)) || feature != nil && (feature.OperationID == "identity.mfa.otp-verify" || organizationInvitationIssuanceOperation(*feature) || oauthRegistrationPreparationSelected(*feature) || providerSigninConsumptionOperation(*feature))
	if err != nil || observed.plan != nil || observed.state == nil || observed.until == nil || (*observed.state != "pending" && *observed.state != "aborted") {
		return nil
	}
	if !selected && feature != nil && credentialResetSelected(*feature) {
		// A reset completion retains its declaration only under
		// RetainResetCompletionDeclarations, which needs the counter
		// preparation column; read it without naming that column so plain
		// reset compositions still observe their profile.
		return reader.QueryRow(ctx, observedRetainedResetDeclarationSQL, id, observed.tenant, observed.purpose, observed.scope, observed.fingerprint, *observed.state, *observed.until).Scan(&observed.preparationProfile, &observed.declaration)
	}
	if !selected {
		return nil
	}
	return reader.QueryRow(ctx, observedRetainedPreparationSQL, id, observed.tenant, observed.purpose, observed.scope, observed.fingerprint, *observed.state, *observed.until).Scan(&observed.preparationProfile, &observed.declaration)
}

const observedRetainedResetDeclarationSQL = `SELECT j.preparation_profile,
 CASE WHEN j.preparation_profile=4 AND (to_jsonb(j)->>'preparation_declaration') LIKE '\\x%'
  AND length(to_jsonb(j)->>'preparation_declaration') BETWEEN 4 AND 131074
  THEN decode(substr(to_jsonb(j)->>'preparation_declaration',3),'hex') END
FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id)
WHERE c.command_id=$1 AND c.tenant_id=$2 AND c.purpose=$3 AND c.safe_fields=$4 AND c.fingerprint=$5
AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose AND j.command_plan IS NULL AND j.state=$6 AND j.lease_until=$7`

const observedRetainedPreparationSQL = `SELECT j.preparation_profile,CASE WHEN octet_length(j.preparation_declaration) BETWEEN 1 AND 65536 THEN j.preparation_declaration END
FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id)
WHERE c.command_id=$1 AND c.tenant_id=$2 AND c.purpose=$3 AND c.safe_fields=$4 AND c.fingerprint=$5
AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose AND j.command_plan IS NULL AND j.state=$6 AND j.lease_until=$7`

// QueryCommand performs one bounded, uncached primary observation and one
// current authorization decision. Caller is trusted authenticated composition,
// never a client-decoded identity override; it must bind actor, tenant, original
// operation and identity.user resource to query.UserID (or the exact
// identity.anonymous-flow resource to query.AnonymousFlowID) at the configured policy
// revision. Command possession is not authorization. The policy receives copied
// bounded inputs, trusted current time and recovery/read-admission attributes.
//
// Valid missing, wrong-scope and denied requests take the same decision/read
// shape and return zero plus ForbiddenError; this does not promise identical
// network latency. Every RecoveryQuery field must match immutable stored scope.
// Successful observations preserve historical metadata, not current identity
// state or authority. Only safe scope/outcome metadata is returned; protected
// replay payloads stay inside the owned adapter/core recovery boundary.
//
// Pending, even expired, returns InProgress; absence never proves NotCommitted.
// Terminal receipts are canonical and classification-checked. Matching claims
// without complete journals fail Unavailable. This method never locks for
// mutation, changes ownership, renews leases or invokes contributors. It is not
// RecoverCommand. QueryPolicy is opt-in; disabled/invalid composition fails
// before I/O. Earlier caller deadlines win; driver/policy errors stay redacted.
func (c *Coordinator) QueryCommand(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (CommandRecord, error) {
	receipt, err := c.queryCommandReceipt(ctx, q, caller)
	return commandRecord(receipt), err
}

func commandRecord(receipt identity.CommandResult) CommandRecord {
	result := CommandRecord{Binding: receipt.Binding, Outcome: receipt.Outcome, RetryAfter: receipt.RetryAfter}
	if receipt.Feature != nil {
		operation := receipt.Feature.Operation
		result.Feature = &operation
	}
	return result
}

// Full replay payloads are adapter-private. The owned UnitOfWork bridge must
// route them through the core's current field redaction, never public lookup.
func (c *Coordinator) queryCommandReceipt(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	return c.queryCommandReceiptChecked(ctx, q, caller, nil)
}

// The optional owned check narrows disclosure after the shared authorization,
// primary read and complete historical validation. It never grants authority.
func (c *Coordinator) queryCommandReceiptChecked(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, check func(commandObservation) error) (identity.CommandResult, error) {
	return c.queryCommandReceiptMapped(ctx, q, caller, check, nil)
}

// Only the authenticated native request-preparation path may supply an absent
// claim's original correlation. Generic queries preserve uniform non-disclosure.
func (c *Coordinator) queryCommandReceiptMapped(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, check func(commandObservation) error, absent *identity.CommandResult) (identity.CommandResult, error) {
	if ctx == nil || c == nil || c.commandRead == nil || c.queryPolicy == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return identity.CommandResult{}, coordinatorError()
	}
	if _, err := identity.ParseCommandID(string(q.CommandID)); err != nil {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "command_id"}
	}
	if !validQuerySubject(q) {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "command_query"}
	}
	for _, value := range []string{string(q.TenantID), string(q.ActorID), string(q.ActorKind), q.OperationID} {
		if !queryScopeText(value) {
			return identity.CommandResult{}, identity.InvalidInputError{Field: "command_query"}
		}
	}
	if q.RecordID != "" && !queryScopeText(q.RecordID) {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "command_query"}
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return identity.CommandResult{}, readFailure(bounded, err)
	}
	allowed, policyErr := c.authorizeCommandQuery(bounded, q, caller)
	// No early denial: the same primary read is performed for missing, wrong
	// scope and denied valid callers. No transaction is held across the policy.
	observed, err := c.commandRead(bounded, q.CommandID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) || bounded.Err() != nil {
		return identity.CommandResult{}, readFailure(bounded, err)
	}
	if policyErr != nil {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	if !allowed {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	if errors.Is(err, pgx.ErrNoRows) && absent != nil {
		return *absent, identity.UnknownCommitError{CommandID: q.CommandID}
	}
	result, receiptErr := commandReceipt(q, observed, err)
	if result.Outcome != identity.CommitOutcomeInvalid && check != nil {
		if err := check(observed); err != nil {
			return identity.CommandResult{}, err
		}
	}
	return result, receiptErr
}

// Both owned recovery and authorized public metadata lookup share the same
// historical fences. This parser grants no caller authorization or ownership.
func commandReceipt(q identity.RecoveryQuery, observed commandObservation, err error) (identity.CommandResult, error) {
	binding, feature, err := commandObservationScope(q, observed, err)
	if err != nil {
		return identity.CommandResult{}, err
	}
	if observed.state == nil || observed.until == nil || !postgresExactTime(*observed.until) || !postgresExactTime(observed.now) {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	var plan CommandPlan
	if !pendingAPIKeyPreparation(binding, feature, observed) && !pendingProviderRefreshPreparation(binding, feature, observed) {
		plan, _, err = observedCommandPlan(binding, feature, observed)
		if err != nil || feature != nil && (plan.Feature == nil || plan.Feature.Operation != *feature) {
			return identity.CommandResult{}, identity.UnavailableError{}
		}
	}
	if *observed.state == "pending" {
		if observed.resultVersion != nil || observed.class != nil || observed.result != nil {
			return identity.CommandResult{}, identity.UnavailableError{}
		}
		retry := observed.until.Sub(observed.now)
		if retry < time.Microsecond {
			retry = time.Microsecond
		} else if retry > time.Minute {
			retry = time.Minute
		}
		result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeInProgress, RetryAfter: retry}
		if feature != nil {
			result.Feature = &identity.FeatureReceipt{Operation: *feature}
		}
		return result, nil
	}
	if observed.resultVersion == nil || *observed.resultVersion != 1 || observed.class == nil || (*observed.state != "committed" && *observed.state != "aborted") {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	result, failureCode, retryAt, err := decodeJournalResultRetry(claimRequest{safeFields: observed.scope, feature: feature}, observed.result, *observed.class)
	if err != nil || (*observed.state == "committed") != (result.Outcome == identity.CommitOutcomeCommitted) {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	if *observed.state == "committed" {
		// A locally valid successor is not this command's declared transition.
		// Compare against immutable history, never today's aggregate or registry.
		if feature != nil {
			if sessionBearerSelected(plan.Feature) {
				version := plan.SessionBearerSourceVersion
				valid := validSessionBearerIssuePlan(binding, plan) || (validSessionBearerAuthorizePlan(binding, plan) && plan.CapabilityIssuance != nil)
				if !valid || result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if scimManagedReconcileDryRunSelected(plan.Feature) {
				version := plan.SCIMReconcileDryRunVersion
				if !validSCIMManagedReconcileDryRunPlan(binding, plan) || result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if scimManagedReconcileWithdrawalSelected(plan.Feature) {
				if !validSCIMManagedReconcileWithdrawalPlan(binding, plan) {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
				version := plan.SCIMManagedReconcileWithdrawal.ContributionVersion
				if result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version+1 {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if scimManagedReconcileApplySelected(plan.Feature) {
				if !validSCIMManagedReconcileApplyPlan(binding, plan) {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
				version := plan.SCIMReconcileApply.ConnectionVersion
				if result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if oauthAccountAccessTokenSelected(plan.Feature) {
				version := plan.OAuthAccountAccessTokenGeneration
				if !validOAuthAccountAccessTokenPlan(binding, plan) || result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if privacyDownloadAuditOnlySelected(plan.Feature) {
				version := plan.PrivacyExportDownloadGeneration
				if version == 0 || !(validPrivacyDownloadIssuancePlan(binding, plan) || validPrivacyDownloadConsumptionPlan(binding, plan)) ||
					result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if privacyExportCancellationSelected(plan.Feature) {
				version := plan.PrivacyExportCancellationVersion
				if version == 0 || !validPrivacyExportCancellationPlan(binding, plan) ||
					result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if auditExportSelected(plan.Feature) {
				if !validAuditExportPlan(binding, plan) || result.Feature.BeforeVersion != auditInvestigationVersion || result.Feature.AfterVersion != auditInvestigationVersion {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if breakGlassAuditOnlySelected(plan.Feature) {
				version := plan.SSOBreakGlassPolicyVersion
				if version == 0 || result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
					return identity.CommandResult{}, identity.UnavailableError{}
				}
			} else if plan.Lifecycle == nil || result.Feature.BeforeVersion != plan.Lifecycle.BeforeVersion || result.Feature.AfterVersion != plan.Lifecycle.AfterVersion {
				return identity.CommandResult{}, identity.UnavailableError{}
			}
		}
		if result.GlobalAuthorityAdvance != nil && (plan.Lifecycle == nil || result.GlobalAuthorityAdvance.BeforeVersion != plan.Lifecycle.BeforeVersion || result.GlobalAuthorityAdvance.AfterVersion != plan.Lifecycle.AfterVersion) {
			return identity.CommandResult{}, identity.UnavailableError{}
		}
		if result.DeletionRequest != nil && (!validDeletionRequestIssuance(binding, plan) || !result.DeletionRequest.ExpiresAt.Equal(plan.CapabilityIssuance.Grants[0].ExpiresAt)) {
			return identity.CommandResult{}, identity.UnavailableError{}
		}
		if result.Deletion != nil && (plan.Lifecycle == nil || result.Deletion.PreviousUserVersion != plan.Lifecycle.BeforeVersion || result.Deletion.UserVersion != plan.Lifecycle.AfterVersion) {
			return identity.CommandResult{}, identity.UnavailableError{}
		}
		if *observed.class != "committed" {
			return identity.CommandResult{}, identity.UnavailableError{}
		}
		return result, nil
	}
	switch *observed.class {
	case "reauthentication-required":
		if feature == nil || !oauthReauthenticationOperation(*feature) {
			return identity.CommandResult{}, identity.UnavailableError{}
		}
		return result, OAuthReauthenticationRequiredError{}
	case "denied":
		if preparationDenialCode(failureCode) {
			return result, preparationDenialError(failureCode, retryAt, observed.now)
		}
		if generationRefusalCode(failureCode) {
			// A journaled generation refusal recovers as the typed refusal its
			// call and same-key replays return.
			return result, featureFailureError(failureCode)
		}
		return result, identity.ForbiddenError{}
	case "conflict":
		if failureCode != 0 {
			return result, featureFailureError(failureCode)
		}
		return result, identity.ConflictError{CommandID: q.CommandID}
	case "cancelled":
		return result, identity.CancelledError{}
	case "deadline-exceeded":
		return result, identity.DeadlineExceededError{}
	case "dependency-failure":
		return result, identity.UnavailableError{}
	default:
		return identity.CommandResult{}, identity.UnavailableError{}
	}
}

// Native refresh may have sent the original provider request without safely
// attaching its result. Permit only a read-only pending observation; do not
// add this profile to observedCommandPlan, which also decides whether generic
// recovery may take ownership or conclude absence of effects.
func pendingProviderRefreshPreparation(binding identity.CommandBinding, feature *identity.FeatureOperation, observed commandObservation) bool {
	if observed.plan != nil || observed.state == nil || *observed.state != "pending" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		!oauthProviderRefreshPreparationClaim(claimRequest{purpose: observed.purpose, feature: feature}) {
		return false
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.declaration)
	if err != nil || plan.Feature == nil || plan.Feature.Operation != *feature || plan.CommandCounters == nil {
		return false
	}
	return plan.Feature.Contributor == (ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.provider-refresh", Version: 1})
}

func passwordChangePreparationOperation(operation identity.FeatureOperation) bool {
	return operation == (identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.change",
		SchemaID: "password-change", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired})
}

// The keyed native password change freezes only this declaration before hashing
// or attaching output (password/postgres/change_phase.go:passwordChangePlan).
// A legacy profile-2 preparation has no declaration and cannot use this proof.
func validPasswordChangePreparation(binding identity.CommandBinding, plan CommandPlan) bool {
	if plan.Feature == nil || !passwordChangePreparationOperation(plan.Feature.Operation) ||
		plan.Feature.Contributor != (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) ||
		binding.ValidateFor(plan.Feature.Operation) != nil || binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(binding.UserID) ||
		plan.SubjectType != "credential" || plan.CommandCounters == nil || plan.CommandCounters.PolicyVersion == 0 || plan.CommandCounters.Fingerprint == ([32]byte{}) ||
		plan.Lifecycle == nil || plan.Lifecycle.EventType != "password.changed.v1" || plan.Lifecycle.BeforeVersion == 0 ||
		plan.Lifecycle.AfterVersion <= plan.Lifecycle.BeforeVersion || plan.Lifecycle.AfterVersion-plan.Lifecycle.BeforeVersion != 1 || len(plan.Audits) != 1 {
		return false
	}
	audit := plan.Audits[0]
	if audit != (AuditPlan{EventType: "identity.password.change", SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
		MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: audit.BindingDigest}) {
		return false
	}
	// Keep the declaration closed to the native password plan's fields. An
	// additional consuming, issuing or lifecycle profile cannot borrow its proof.
	native := CommandPlan{Contributors: plan.Contributors, Audits: plan.Audits, Lifecycle: plan.Lifecycle,
		CommandCounters: plan.CommandCounters, Feature: plan.Feature, SubjectType: plan.SubjectType, Digest: plan.Digest}
	return reflect.DeepEqual(plan, native)
}

// The native email-link, phone and email OTP reset completions freeze only
// this consuming declaration before hashing (password/postgres
// resetServiceAuditDeclaration). Its capability, OTP and risk-evidence
// consumption commits only with final attachment
// (resetAuthenticationPreparation), and preparation itself generates only the
// sealed hash, so an absent attachment under the claim and journal locks
// proves no effect began. The declaration stays closed to those fields.
func validCredentialResetPreparation(binding identity.CommandBinding, plan CommandPlan) bool {
	if plan.Feature == nil || !credentialResetSelected(plan.Feature.Operation) || !resetAuthenticationPreparation(plan) ||
		plan.Feature.Contributor != (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) ||
		binding.ValidateFor(plan.Feature.Operation) != nil || plan.SubjectType != "credential" ||
		plan.Lifecycle == nil || plan.Lifecycle.EventType != "password.reset.v1" || plan.Lifecycle.BeforeVersion == 0 ||
		plan.Lifecycle.AfterVersion <= plan.Lifecycle.BeforeVersion || plan.Lifecycle.AfterVersion-plan.Lifecycle.BeforeVersion != 1 || len(plan.Audits) != 1 {
		return false
	}
	audit := plan.Audits[0]
	if audit != (AuditPlan{EventType: plan.Feature.Operation.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
		MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: audit.BindingDigest}) {
		return false
	}
	native := CommandPlan{Contributors: plan.Contributors, Audits: plan.Audits, Lifecycle: plan.Lifecycle, Feature: plan.Feature,
		SubjectType: plan.SubjectType, Digest: plan.Digest, Capability: plan.Capability, OTP: plan.OTP, RiskEvidence: plan.RiskEvidence}
	return reflect.DeepEqual(plan, native)
}

// An authenticated preparation declaration permits observation of pending or
// aborted history, never success. Entropy-only feature recovery can use absent
// final attachment under claim/journal exclusion. Original OAuth preparation
// instead preserves uncertainty about external exchange. Neither observation
// restores generated credentials or original code/browser custody.
func observedCommandPlan(binding identity.CommandBinding, feature *identity.FeatureOperation, observed commandObservation) (CommandPlan, bool, error) {
	if len(observed.fingerprint) != 32 {
		return CommandPlan{}, false, identity.UnavailableError{}
	}
	fp := [32]byte(observed.fingerprint)
	if observed.plan == nil {
		if feature == nil && accountUnlinkBinding(binding) && observed.state != nil && (*observed.state == "pending" || *observed.state == "aborted") && observed.preparationProfile != nil && *observed.preparationProfile == 6 {
			plan, err := decodeKernelPlan(binding, fp, observed.declaration)
			if err != nil || plan.AccountLinkState != nil || plan.Capability != nil || plan.CommandCounters == nil {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if feature == nil && accountLinkBinding(binding) && observed.state != nil && (*observed.state == "pending" || *observed.state == "aborted") && observed.preparationProfile != nil && *observed.preparationProfile == 5 {
			plan, err := decodeKernelPlan(binding, fp, observed.declaration)
			if err != nil || plan.AccountLinkState == nil || plan.Capability != nil || plan.CommandCounters == nil {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if feature == nil || observed.state == nil || (*observed.state != "pending" && *observed.state != "aborted") || observed.preparationProfile == nil || (*observed.preparationProfile != 3 && *observed.preparationProfile != 4) {
			return CommandPlan{}, false, identity.UnavailableError{}
		}
		// TOTP and OTP enrollment share a declaration. Only the exact native
		// recovery reader authenticates the method; generic readers cannot use it.
		if observed.totpUnattachedAuthenticated && *feature == totpEnrollmentOutputOperation() {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || *observed.preparationProfile != 4 || !validTOTPUnattachedEnrollmentPreparation(binding, plan) {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if passwordChangePreparationOperation(*feature) {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || *observed.preparationProfile != 4 || !validPasswordChangePreparation(binding, plan) {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if credentialResetSelected(*feature) {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || *observed.preparationProfile != 4 || !validCredentialResetPreparation(binding, plan) || plan.Feature.Operation != *feature {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if organizationInvitationIssuanceOperation(*feature) {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || !validOrganizationInvitationPreparation(binding, plan) {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if *feature == SessionTransferGenerateRegistration().Operation {
			// Transfer preparation has no session or capability side effect until
			// the final plan attaches. Expose only its original protected start,
			// never an issued proof inferred from unattached ciphertext.
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || *observed.preparationProfile != 3 || !validSessionProofGenerationPlan(binding, plan) || plan.CapabilityIssuance != nil {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if *feature == SessionBearerAuthorizeRegistration().Operation || *feature == SessionBearerIssueRegistration().Operation {
			// These profile-3 declarations precede entropy-only preparation.
			// Authorization has not issued a continuation; issuance retains only
			// its original one-use proof, never a generated bearer or final effect.
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || *observed.preparationProfile != 3 {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			if *feature == SessionBearerAuthorizeRegistration().Operation {
				if !validSessionBearerAuthorizePlan(binding, plan) || plan.CapabilityIssuance != nil {
					return CommandPlan{}, false, identity.UnavailableError{}
				}
			} else if !validSessionBearerIssuePlan(binding, plan) {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if *feature == SessionTransferConsumeRegistration().Operation {
			// Transfer reserves neither the target browser nor the proof during
			// entropy-only preparation. No final attachment means no effect began.
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || *observed.preparationProfile != 3 || !validSessionTransferConsumePlan(binding, plan) {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if oauthRegistrationPreparationSelected(*feature) {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || !validOAuthRegistrationPreparation(binding, plan) || plan.Feature.Operation != *feature {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if providerSigninConsumptionOperation(*feature) {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || !providerSigninPreparation(plan) {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if *feature == SSOSAMLLogoutRelayIssueOperation() {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || *observed.preparationProfile != 4 || !validSSOSAMLLogoutRelayIssuePlanMode(binding, plan, true) {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if *feature == PasswordResetRequestCaptchaOperation() {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			// Provider issuance has its own command. An unattached reset cannot
			// report CAPTCHA consumption, capability issuance or delivery.
			if err != nil || *observed.preparationProfile != 4 || !validResetRequestCaptchaPlan(binding, plan) ||
				plan.CaptchaEvidence != nil || plan.CapabilityIssuance != nil {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if feature.OperationID == "identity.mfa.trusted-device-use" {
			plan, err := decodeFeaturePlan(binding, fp, observed.declaration)
			if err != nil || !validMFACompletionPlan(binding, plan) || plan.Feature.Operation != *feature || plan.CommandCounters == nil {
				return CommandPlan{}, false, identity.UnavailableError{}
			}
			return plan, true, nil
		}
		if feature.OperationID != "identity.mfa.otp-verify" {
			return CommandPlan{}, false, identity.UnavailableError{}
		}
		_, plan, err := decodeMFAOTPPreparation(binding, fp, observed.declaration)
		if err != nil || plan.Feature.Operation != *feature {
			return CommandPlan{}, false, identity.UnavailableError{}
		}
		return plan, true, nil
	}
	if len(observed.plan) == 0 || len(observed.plan) > 65536 {
		return CommandPlan{}, false, identity.UnavailableError{}
	}
	if feature == nil {
		plan, err := decodeKernelPlan(binding, fp, observed.plan)
		return plan, false, err
	}
	plan, err := decodeFeaturePlan(binding, fp, observed.plan)
	return plan, false, err
}

// Shared by receipt lookup and native preparation reads. Original scope is
// correlation only; each caller establishes current disclosure policy first.
func commandObservationScope(q identity.RecoveryQuery, observed commandObservation, err error) (identity.CommandBinding, *identity.FeatureOperation, error) {
	zero := identity.CommandBinding{}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return zero, nil, identity.UnavailableError{}
	}
	if errors.Is(err, pgx.ErrNoRows) || observed.retired || observed.tenant != string(q.TenantID) || observed.purpose != q.OperationID {
		return zero, nil, identity.ForbiddenError{}
	}
	binding, feature, err := decodeObservedScope(observed.scope)
	if err != nil {
		return zero, nil, identity.UnavailableError{}
	}
	if binding.CommandID != q.CommandID || binding.TenantID != q.TenantID || binding.UserID != q.UserID || binding.AnonymousFlowID != q.AnonymousFlowID || binding.ActorID != q.ActorID || binding.ActorKind != q.ActorKind || binding.OperationID != q.OperationID || binding.RecordID != q.RecordID || binding.LinkMode != q.LinkMode {
		return zero, nil, identity.ForbiddenError{}
	}
	return binding, feature, nil
}

func (c *Coordinator) authorizeCommandQuery(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (allowed bool, err error) {
	return authorizeCommandObservation(ctx, q, caller, c.queryPolicy, false)
}

func authorizeCommandObservation(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, policy *CommandQueryPolicy, admission bool) (bool, error) {
	if q.OperationID == identity.RiskPolicyChangeOperation().OperationID {
		if !validQuerySubject(q) {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, RiskPolicyResource, q.RecordID)
	}
	if q.OperationID == identity.HIBPCacheResetOperation().OperationID || q.OperationID == identity.HIBPConfigurationChangeOperation().OperationID {
		if !validQuerySubject(q) {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, HIBPConfigurationResource, q.RecordID)
	}
	if q.OperationID == identity.CaptchaSiteDisableOperation().OperationID || q.OperationID == identity.CaptchaSiteConfigurationChangeOperation().OperationID || q.OperationID == identity.CaptchaSiteSecretRotateOperation().OperationID {
		if !validQuerySubject(q) {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, CaptchaSiteResource, q.RecordID)
	}
	if q.OperationID == identity.GlobalAuthorityAdvanceOperation {
		return false, nil
	}
	if platformCatalogOperation(q.OperationID) {
		if !validQuerySubject(q) || q.RecordID == "" {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, platformResourceType, q.RecordID)
	}
	if tenantLifecycleOperation(q.OperationID) {
		if policy == nil || !validQuerySubject(q) || q.RecordID != string(q.TenantID) || !queryScopeText(string(policy.tenantLifecycleDecisionTenant)) {
			return false, nil
		}
		return authorizeCommandResourceIn(ctx, q, caller, policy, admission, policy.tenantLifecycleDecisionTenant, TenantResource, q.RecordID)
	}
	if q.OperationID == identity.SSODirectorySyncSourcePassFinishOperation().OperationID || q.OperationID == identity.SSODirectorySyncSourcePassAdvanceOperation().OperationID ||
		q.OperationID == identity.SSODirectoryGenerationCloseOrganizationDeletionOperation().OperationID {
		if !validQuerySubject(q) {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, SSODirectorySyncGenerationResource, q.RecordID)
	}
	if q.OperationID == identity.OrganizationDeletionCloseOperation().OperationID {
		if !validQuerySubject(q) {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, OrganizationResource, q.RecordID)
	}
	if scimOrganizationDeletionOperationID(q.OperationID) || q.OperationID == identity.SSOSCIMDeletionOrganizationDeletionOperation().OperationID {
		if !validQuerySubject(q) {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, SCIMConnectionResource, q.RecordID)
	}
	if q.OperationID == identity.UserAnonymizeSettleOperation().OperationID {
		if !validQuerySubject(q) {
			return false, nil
		}
		return authorizeCommandResource(ctx, q, caller, policy, admission, "identity.user", q.RecordID)
	}
	resourceType, resourceID := authorization.ResourceType("identity.user"), string(q.UserID)
	if q.AnonymousFlowID != "" {
		resourceType, resourceID = "identity.anonymous-flow", q.AnonymousFlowID
	}
	return authorizeCommandResource(ctx, q, caller, policy, admission, resourceType, resourceID)
}

func authorizeCommandResource(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, policy *CommandQueryPolicy, admission bool, resourceType authorization.ResourceType, resourceID string) (bool, error) {
	return authorizeCommandResourceIn(ctx, q, caller, policy, admission, q.TenantID, resourceType, resourceID)
}

// authorizeCommandResourceIn evaluates the decision in decisionTenant, which is
// the command's own tenant except for control-plane tenant lifecycle.
func authorizeCommandResourceIn(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, policy *CommandQueryPolicy, admission bool, decisionTenant identity.TenantID, resourceType authorization.ResourceType, resourceID string) (allowed bool, err error) {
	defer func() {
		if recover() != nil {
			allowed, err = false, identity.UnavailableError{}
		}
	}()
	if !boundedQueryCaller(caller) {
		return false, nil
	}
	dc := caller.Clone()
	now := policy.Clock.Now()
	if now.IsZero() {
		return false, identity.UnavailableError{}
	}
	dc.Request.Environment.Time = now.UTC()
	if dc.Request.Resource.Attributes == nil {
		dc.Request.Resource.Attributes = make(authorization.Attributes)
	}
	for name := range dc.Request.Resource.Attributes {
		if strings.HasPrefix(string(name), "identity.command.") {
			delete(dc.Request.Resource.Attributes, name)
		}
	}
	dc.Request.Resource.Attributes["identity.command.recovery"] = authorization.BoolValue(!admission)
	dc.Request.Resource.Attributes["identity.command.read-admission"] = authorization.BoolValue(admission)
	dc.Request.Resource.Attributes["identity.command.id"] = authorization.StringValue(string(q.CommandID))
	dc.Request.Resource.Attributes["identity.command.record-id"] = authorization.StringValue(q.RecordID)
	dc.Request.Resource.Attributes["identity.command.link-mode"] = authorization.StringValue(strconv.FormatUint(uint64(q.LinkMode), 10))
	if len(dc.Request.Resource.Attributes) > 128 {
		return false, nil
	}
	decision, err := policy.Authorization.Decide(ctx, dc)
	if err != nil {
		return false, identity.UnavailableError{}
	}
	r := dc.Request
	matched := r.Subject.ID == authorization.SubjectID(q.ActorID) && r.Subject.Kind == q.ActorKind && r.Tenant == authorization.TenantID(decisionTenant) && r.Action == authorization.Action(q.OperationID) && r.Resource.Type == resourceType && r.Resource.ID == authorization.ResourceID(resourceID) && dc.PolicyRevision == authorization.Revision(policy.PolicyVersion)
	return matched && decision.Outcome == authorization.Allow && decision.Revision == authorization.Revision(policy.PolicyVersion), nil
}

func validQuerySubject(q identity.RecoveryQuery) bool {
	if q.OperationID == identity.RiskPolicyChangeOperation().OperationID {
		return q.UserID == "" && q.AnonymousFlowID == "" && q.ActorKind == authorization.SubjectServiceAccount && q.LinkMode == 0 && queryScopeText(q.RecordID)
	}
	if q.OperationID == identity.HIBPCacheResetOperation().OperationID || q.OperationID == identity.HIBPConfigurationChangeOperation().OperationID {
		return q.UserID == "" && q.AnonymousFlowID == "" && q.ActorKind == authorization.SubjectServiceAccount && q.LinkMode == 0 && queryScopeText(q.RecordID)
	}
	if q.OperationID == identity.CaptchaSiteDisableOperation().OperationID || q.OperationID == identity.CaptchaSiteConfigurationChangeOperation().OperationID || q.OperationID == identity.CaptchaSiteSecretRotateOperation().OperationID {
		return q.UserID == "" && q.AnonymousFlowID == "" && q.ActorKind == authorization.SubjectServiceAccount && q.LinkMode == 0 && queryScopeText(q.RecordID)
	}
	if q.OperationID == identity.SSODirectorySyncSourcePassFinishOperation().OperationID || q.OperationID == identity.SSODirectorySyncSourcePassAdvanceOperation().OperationID ||
		q.OperationID == identity.SSODirectoryGenerationCloseOrganizationDeletionOperation().OperationID {
		return q.UserID == "" && q.AnonymousFlowID == "" && q.ActorKind == authorization.SubjectServiceAccount && q.LinkMode == 0 && queryScopeText(q.RecordID)
	}
	if tenantLifecycleOperation(q.OperationID) || q.OperationID == identity.OrganizationDeletionCloseOperation().OperationID || q.OperationID == identity.UserAnonymizeSettleOperation().OperationID || scimOrganizationDeletionOperationID(q.OperationID) || q.OperationID == identity.SSOSCIMDeletionOrganizationDeletionOperation().OperationID {
		return q.UserID == "" && q.AnonymousFlowID == "" && q.ActorKind == authorization.SubjectServiceAccount && q.LinkMode == 0 && queryScopeText(q.RecordID)
	}
	if q.AnonymousFlowID != "" {
		return q.UserID == "" && queryScopeText(q.AnonymousFlowID)
	}
	return queryScopeText(string(q.UserID))
}

func queryScopeText(value string) bool {
	if len(value) == 0 || len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if character <= ' ' || character == 0x7f {
			return false
		}
	}
	return true
}

func boundedQueryCaller(dc authorization.DecisionContext) bool {
	if len(dc.Request.Subject.Groups) > 32 || dc.Validate() != nil {
		return false
	}
	for _, value := range []string{string(dc.Request.Subject.ID), string(dc.Request.Subject.Kind), string(dc.Request.Tenant), string(dc.Request.Action), string(dc.Request.Resource.Type), string(dc.Request.Resource.ID)} {
		if len(value) == 0 || len(value) > 128 || !utf8.ValidString(value) {
			return false
		}
	}
	for _, group := range dc.Request.Subject.Groups {
		if len(group) == 0 || len(group) > 128 || !utf8.ValidString(string(group)) {
			return false
		}
	}
	for _, attrs := range []authorization.Attributes{dc.Request.Subject.Attributes, dc.Request.Resource.Attributes, dc.Request.Environment.Attributes, dc.Request.Attributes} {
		if len(attrs) > 128 {
			return false
		}
		for name, value := range attrs {
			if len(name) == 0 || len(name) > 128 || !utf8.ValidString(string(name)) || value.Kind() == authorization.ValueMissing {
				return false
			}
			if text, ok := value.String(); ok && (len(text) > 4096 || !utf8.ValidString(text)) {
				return false
			}
			if count, ok := value.CollectionLength(); ok {
				if count > 64 {
					return false
				}
				items, _ := value.StringSet()
				for _, text := range items {
					if len(text) > 4096 || !utf8.ValidString(text) {
						return false
					}
				}
			}
		}
	}
	return true
}
