package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

var _ apikey.AtomicVerifier = (*Service)(nil)

func verificationOperation(unknown bool) identity.FeatureOperation {
	op := identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.verify", SchemaID: "apikey-verify-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted}
	if unknown {
		op.SchemaID, op.SubjectRequirement = "apikey-verify-unknown-v1", identity.FeatureSubjectAnonymousFlow
	}
	return op
}

func verificationBindingOperation(b identity.CommandBinding) identity.FeatureOperation {
	op := verificationOperation(b.UserID == "")
	if b.UserID == "" && b.ActorKind == authorization.SubjectAPIKey {
		op.SchemaID = "apikey-verify-organization-v1"
	}
	return op
}

// VerifyAndConsume authenticates one original owner-bound
// attempt through the native primary owners and sole identity coordinator.
// Required permissions intersect current policy; strict reduction is atomic
// even when use of a removed permission denies. No browser session is created.
// Preserve Fingerprint and Original for ambiguous outcome inquiry; retries
// cannot refresh a recorded positive result or repeat a permission transition.
func (s *Service) VerifyAndConsume(ctx context.Context, r apikey.AtomicVerificationRequest) (out apikey.AtomicVerificationResult, err error) {
	if s == nil || s.config == nil || ctx == nil {
		return out, apikey.ErrInvalid
	}
	configuration, selectionErr := s.selectedConfiguration(r.ConfigurationID, r.ConfigurationRevision)
	retainedIneligible := false
	if selectionErr != nil {
		// A retained revision past its cutoff can no longer verify, but a retry
		// of an attempt committed before it must still recover that receipt.
		// It runs observe-only below: no Execute, debit or principal.
		historical, err := s.historicalConfiguration(r.ConfigurationID, r.ConfigurationRevision)
		if err != nil || !s.isRetainedRevision(historical) {
			return out, selectionErr
		}
		configuration, retainedIneligible = historical, true
	}
	s = s.withConfiguration(configuration)
	if r.Validate(configuration) != nil {
		return out, apikey.ErrInvalid
	}
	out = apikey.AtomicVerificationResult{AttemptID: r.AttemptID, State: apikey.VerificationAttemptNotDebited, Outcome: identity.CommitOutcomeNotCommitted}
	finite := configuration.Spec().Quota == apikey.QuotaTokenBucket
	if finite {
		out.State, out.Outcome = apikey.VerificationAttemptPossibleDebit, identity.CommitOutcomeUnknown
		defer func() {
			if out.State == apikey.VerificationAttemptPossibleDebit {
				out, err = s.unknownVerification(out)
			}
		}()
	}
	r.RequiredPermissions = slices.Clone(r.RequiredPermissions)
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out.Result = nil
			out.Quota = nil
			err = identity.UnavailableError{}
			if out.Fingerprint != ([32]byte{}) {
				out.Outcome = identity.CommitOutcomeUnknown
				out, err = s.unknownVerification(out)
			}
		}
	}()
	var configurationErr error
	if finite {
		if err := s.currentVerificationDirectory(ctx, r.TenantID); err != nil {
			return out, err
		}
		configurationErr = s.supersessionAuthority(ctx, r.TenantID)
		if configurationErr != nil && !errors.Is(configurationErr, errConfigurationSuperseded) {
			return out, configurationErr
		}
	} else {
		directory, err := s.directory.GetDirectoryAuthority(ctx, kernel.DirectoryAuthorityQuery{GlobalAuthorityID: s.config().Profile.GlobalAuthorityID, TenantID: r.TenantID})
		if err != nil {
			return out, nativeError(ctx, err)
		}
		if !directory.Enabled {
			return out, apikey.ErrDenied
		}
	}
	if retainedIneligible && configurationErr == nil {
		configurationErr = apikey.ErrDenied
	}
	digest, err := s.presentedDigest(r)
	if err != nil {
		return out, err
	}
	record, err := s.verificationCandidate(ctx, r, digest)
	if err != nil {
		return out, err
	}
	if finite && record != nil {
		if err := s.currentQuotaVerificationOwner(ctx, *record); err != nil {
			return out, err
		}
	}
	if original, exists, err := s.retainedVerificationCandidate(ctx, r); err != nil {
		return out, err
	} else if exists {
		record = original
	}
	if record != nil && record.Owner.Spec().Kind == apikey.OwnerOrganization && (s.organization == nil || s.organization.repository == nil) {
		return out, apikey.ErrDenied
	}
	p := &verificationPhase{service: s, request: r, presented: digest, candidate: record}
	p.original, err = p.originalCommand()
	if err != nil {
		return out, err
	}
	p.coordinator, p.registry, err = s.compose(p)
	if err != nil {
		return out, nativeError(ctx, err)
	}
	if err := p.restoreOriginal(ctx); err != nil {
		return out, nativeError(ctx, err)
	}
	if p.refusable {
		// Definite key-state refusals are answered before the attempt is
		// claimed or executed. The in-Work fences stay as the fail-closed
		// backstop for a change that races these checks; a retry then
		// reaches them and gets the definite answer.
		if err := s.definiteVerificationRefusal(ctx, r.TenantID, record, digest, retainedIneligible); err != nil {
			if !errors.Is(err, apikey.ErrDenied) {
				return out, err
			}
			// A duplicate of this attempt may have claimed and committed
			// since the first observation. Answer definitely only if the
			// attempt is still unclaimed or terminally not committed;
			// otherwise take the existing path, which replays the original.
			if p.stillRefusable(ctx) {
				out.State, out.Outcome = apikey.VerificationAttemptNotDebited, identity.CommitOutcomeNotCommitted
				return out, err
			}
		}
	}
	if configurationErr != nil {
		// A superseded configuration or a retained revision past its cutoff
		// permits only observation of an exact already committed original.
		// This path never submits Execute or another debit.
		kind, target := "identity.user", string(p.binding.UserID)
		if p.binding.UserID == "" {
			kind, target = "identity.anonymous-flow", p.binding.AnonymousFlowID
		}
		observed, fp, err := p.coordinator.ObserveAPIKeyVerificationCommand(ctx, p.original, p.caller(kind, target))
		if err != nil {
			// A refused observation is a denial; a storage or policy outage
			// is unavailable, never a definite refusal.
			return out, nativeError(ctx, err)
		}
		if observed.Absent || observed.Record.Outcome != identity.CommitOutcomeCommitted {
			// A retired retained revision is a definite refusal. Otherwise
			// an unseen attempt gets exactly the withdrawn-configuration
			// answer on every profile, so the cutoff or supersession is not
			// disclosed by a different error class or outcome.
			if retainedIneligible {
				retired, err := s.retainedRevisionRetired(ctx, r.TenantID)
				if err != nil {
					return out, err
				}
				if retired {
					out.State, out.Outcome = apikey.VerificationAttemptNotDebited, identity.CommitOutcomeNotCommitted
					return out, apikey.ErrDenied
				}
			}
			// On an unlimited profile the withdrawn-configuration answer
			// carries the claim's fingerprint and original scope, so this one
			// does too; on a finite profile both stay zero. Reconciliation
			// still tells them apart: this attempt is never claimed, while
			// the withdrawn one was claimed through Execute. That limit is
			// accepted, since claiming here would submit a command.
			if fp != ([32]byte{}) && s.config().Configuration.Spec().Quota != apikey.QuotaTokenBucket {
				out.Fingerprint, out.Original = fp, p.query()
			}
			return s.unknownVerification(out)
		}
		out.Fingerprint, out.Original, out.Outcome, out.State = fp, p.query(), identity.CommitOutcomeCommitted, apikey.VerificationAttemptNotDebited
		return s.verificationEffect(ctx, out)
	}
	plan, err := p.plan()
	if err != nil {
		return out, nativeError(ctx, err)
	}
	result, fp, executionErr := p.coordinator.ExecutePreparedAPIKeyVerification(ctx, p.original, plan)
	out.Fingerprint = fp
	if fp != ([32]byte{}) {
		out.Original = p.query()
	}
	if result.Validate() != nil {
		if fp != ([32]byte{}) && configuration.Spec().Quota == apikey.QuotaTokenBucket {
			return s.unknownVerification(out)
		}
		return out, nativeError(ctx, executionErr)
	}
	out.Outcome, out.State = result.Outcome, apikey.VerificationAttemptNotDebited
	if result.Outcome == identity.CommitOutcomeInProgress || result.Outcome == identity.CommitOutcomeUnknown {
		return s.unknownVerification(out)
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		if executionErr == nil {
			executionErr = apikey.ErrDenied
		}
		return out, nativeError(ctx, executionErr)
	}
	return s.verificationEffect(ctx, out)
}

// definiteVerificationRefusal answers only the refusals the verification
// contract already makes definite: an organization owner that is no longer
// active at the key's credential epoch. Every state the contract treats as
// undisclosed is left to the existing paths: a disabled, withdrawn or
// superseded configuration, a disabled retained revision and a retained
// revision past its cutoff. That undisclosed answer is a deliberate
// non-disclosure contract, not a misclassified refusal: do not turn it into
// a definite denial here.
//
// The refusal is answered only to a caller that proved the key: the
// presented secret must match the stored digest first. Without that proof
// the attempt takes the existing path, so knowing a key ID alone discloses
// nothing new about its owner.
func (s *Service) definiteVerificationRefusal(ctx context.Context, tenant identity.TenantID, record *apikey.Record, presented apikey.Digest, retainedIneligible bool) error {
	if retainedIneligible || record == nil || record.Owner.Spec().Kind != apikey.OwnerOrganization {
		return nil
	}
	if _, err := s.configurationAuthority(ctx, tenant); err != nil {
		return nil
	}
	if proved, err := s.presentedSecretMatches(ctx, tenant, *record, presented); err != nil || !proved {
		return nil
	}
	return s.currentOrganizationCredential(ctx, tenant, *record)
}

// presentedSecretMatches compares the presented digest with the stored one
// in constant time, without a lock; Work still compares under its lock.
func (s *Service) presentedSecretMatches(ctx context.Context, tenant identity.TenantID, record apikey.Record, presented apikey.Digest) (bool, error) {
	var pepper int64
	var stored []byte
	err := s.pool.Raw().QueryRow(ctx, `SELECT pepper_version,lookup_digest FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, string(tenant), record.ConfigurationID, string(record.ID)).Scan(&pepper, &stored)
	if err != nil || len(stored) != 32 || pepper < 0 || pepper > 4294967295 {
		return false, err
	}
	return presented.Equal(apikey.Digest{PepperVersion: uint32(pepper), Sum: [32]byte(stored)}), nil
}

// retainedRevisionRetired reports that the tenant holds no retained row for
// the configuration any more: the retained revision was retired.
func (s *Service) retainedRevisionRetired(ctx context.Context, tenant identity.TenantID) (bool, error) {
	var exists bool
	if err := s.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2)`, string(tenant), s.issuanceConfiguration.Spec().ID).Scan(&exists); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, identity.UnavailableError{}
	}
	return !exists, nil
}

// currentOrganizationCredential refuses an organization-owned key whose
// organization is no longer active or whose credential epoch has advanced
// since the key was bound to it. Read failures stay unavailable.
func (s *Service) currentOrganizationCredential(ctx context.Context, tenant identity.TenantID, record apikey.Record) error {
	observed, err := s.organization.repository.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: organization.ID(record.Owner.Spec().OrganizationID)})
	if errors.Is(err, organization.ErrForbidden) || err == nil && observed.CredentialVersion != record.Owner.Spec().Version {
		return apikey.ErrDenied
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return identity.UnavailableError{}
	}
	return nil
}

func (s *Service) presentedDigest(r apikey.AtomicVerificationRequest) (apikey.Digest, error) {
	if s.config().Configuration.Spec().Algorithm == apikey.AlgorithmLegacySHA256V1 {
		legacy, err := r.LegacySecret.Digest(s.config().Configuration)
		return apikey.Digest{Sum: legacy.Sum()}, err
	}
	return r.Secret.Digest(s.config().Pepper, string(r.TenantID), s.config().Configuration)
}

// ReconcileVerifyAndConsume asks only about the exact original submitted
// attempt. It carries no raw key, performs no comparison/debit, cannot create
// a missing command and never renews the original result's validity window.
// Current coordinator query policy authorizes disclosure. Expired committed
// success remains committed history but discloses no usable principal.
func (s *Service) ReconcileVerifyAndConsume(ctx context.Context, q apikey.VerificationReconcileQuery) (out apikey.AtomicVerificationResult, err error) {
	if s == nil || s.config == nil || ctx == nil || q.Validate() != nil {
		return out, apikey.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	if s.config().Configuration.Spec().Quota == apikey.QuotaTokenBucket {
		// Caller-provided original scope is not a newly disclosed observation.
		out = apikey.AtomicVerificationResult{AttemptID: q.AttemptID, Fingerprint: q.Fingerprint, Original: q.Original, State: apikey.VerificationAttemptPossibleDebit, Outcome: identity.CommitOutcomeUnknown}
		defer func() {
			if out.State == apikey.VerificationAttemptPossibleDebit {
				out, err = s.unknownVerification(out)
			}
		}()
	}
	var configuration apikey.Configuration
	var current apikey.Record
	if q.Original.ActorKind == authorization.SubjectServiceAccount {
		configuration, err = s.selectedConfiguration(string(q.Original.ActorID), 0)
	} else {
		current, configuration, err = s.managementRecord(ctx, q.TenantID, apikey.KeyID(q.Original.ActorID))
	}
	if err != nil {
		return out, nativeError(ctx, err)
	}
	s = s.withConfiguration(configuration)
	var configurationErr error
	if configuration.Spec().Quota == apikey.QuotaTokenBucket {
		if err := s.currentVerificationDirectory(ctx, q.TenantID); err != nil {
			return out, err
		}
		configurationErr = s.supersessionAuthority(ctx, q.TenantID)
		if configurationErr != nil && !errors.Is(configurationErr, errConfigurationSuperseded) {
			return out, configurationErr
		}
		if current.ID != "" {
			if err := s.currentQuotaVerificationOwner(ctx, current); err != nil {
				return out, err
			}
		}
	} else {
		out = apikey.AtomicVerificationResult{}
	}
	p := &verificationPhase{service: s, binding: recoveryBinding(q.Original)}
	p.coordinator, p.registry, err = s.compose(p)
	if err != nil {
		return out, nativeError(ctx, err)
	}
	kind, target := "identity.user", string(q.Original.UserID)
	if q.Original.AnonymousFlowID != "" {
		kind, target = "identity.anonymous-flow", q.Original.AnonymousFlowID
	}
	if configurationErr != nil {
		observed, err := p.coordinator.ObserveCommandAdmission(ctx, q.Original, p.caller(kind, target))
		if err != nil || observed.Absent || observed.Record.Outcome != identity.CommitOutcomeCommitted {
			return out, apikey.ErrDenied
		}
	}
	result, recoveryErr := p.coordinator.RecoverAPIKeyVerificationCommand(ctx, q.Original, q.Fingerprint, p.caller(kind, target))
	out = apikey.AtomicVerificationResult{AttemptID: q.AttemptID, Fingerprint: q.Fingerprint, Original: q.Original, State: apikey.VerificationAttemptNotDebited, Outcome: result.Outcome}
	if result.Validate() != nil {
		if configuration.Spec().Quota == apikey.QuotaTokenBucket {
			return s.unknownVerification(out)
		}
		return apikey.AtomicVerificationResult{}, nativeError(ctx, recoveryErr)
	}
	if result.Outcome == identity.CommitOutcomeInProgress || result.Outcome == identity.CommitOutcomeUnknown {
		return s.unknownVerification(out)
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		return out, nativeError(ctx, recoveryErr)
	}
	return s.verificationEffect(ctx, out)
}

// These existing public primary readers are denial gates, not new authority
// evidence. They neither query original history nor alter its versions/deadline.
// Without admission, no absence or original non-debit can safely be inferred.
func (s *Service) currentVerificationDirectory(ctx context.Context, tenant identity.TenantID) error {
	directory, err := s.directory.GetDirectoryAuthority(ctx, kernel.DirectoryAuthorityQuery{GlobalAuthorityID: s.config().Profile.GlobalAuthorityID, TenantID: tenant})
	if err != nil || !directory.Enabled {
		return apikey.ErrDenied
	}
	return nil
}

func (s *Service) currentQuotaVerificationOwner(ctx context.Context, record apikey.Record) error {
	if record.Status != apikey.KeyActive {
		return apikey.ErrDenied
	}
	owner := record.Owner.Spec()
	if owner.Kind == apikey.OwnerOrganization {
		if s.organization == nil || s.organization.repository == nil {
			return apikey.ErrDenied
		}
		observed, err := s.organization.repository.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: owner.TenantID, OrganizationID: organization.ID(owner.OrganizationID)})
		if err != nil || observed.CredentialVersion != owner.Version {
			return apikey.ErrDenied
		}
		return nil
	}
	status, err := s.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: owner.TenantID, UserID: owner.UserID})
	if err != nil || status.User.Status != identity.StatusActive {
		return apikey.ErrDenied
	}
	return nil
}

func recoveryBinding(q identity.RecoveryQuery) identity.CommandBinding {
	op := verificationBindingOperation(identity.CommandBinding{UserID: q.UserID, ActorKind: q.ActorKind})
	return identity.CommandBinding{CommandID: q.CommandID, TenantID: q.TenantID, UserID: q.UserID, AnonymousFlowID: q.AnonymousFlowID, ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion}
}

// storedAtOtherRevision reports a canonical record of the requested
// configuration whose stored revision differs from the requested one.
func storedAtOtherRevision(wire []byte, r apikey.AtomicVerificationRequest) bool {
	var stored keyRecord
	if len(wire) == 0 || len(wire) > maximumRecordBytes || decodeCanonical(wire, &stored) != nil {
		return false
	}
	return stored.ConfigurationID == r.ConfigurationID && stored.ConfigurationRevision != 0 && stored.ConfigurationRevision != r.ConfigurationRevision && stored.Owner.TenantID == r.TenantID
}

func (s *Service) verificationCandidate(ctx context.Context, r apikey.AtomicVerificationRequest, digest apikey.Digest) (*apikey.Record, error) {
	query := `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND pepper_version=$3 AND lookup_digest=$4`
	args := []any{string(r.TenantID), r.ConfigurationID, int64(digest.PepperVersion), digest.Sum[:]}
	if r.Candidate != "" {
		query = `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`
		args = []any{string(r.TenantID), r.ConfigurationID, string(r.Candidate)}
	}
	var wire []byte
	err := s.pool.Raw().QueryRow(ctx, query, args...).Scan(&wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, nativeError(ctx, err)
	}
	record, err := decodeRecord(wire, s.config().Configuration)
	if err != nil && storedAtOtherRevision(wire, r) {
		// A well-formed row of this configuration stored at another revision,
		// such as a retained key named at the current revision or a retired
		// tombstone re-encoded at the current one, is no credential of the
		// requested revision: a definite denial, not an outage.
		return nil, nil
	}
	if err != nil || record.Owner.Spec().TenantID != r.TenantID || r.Candidate != "" && record.ID != r.Candidate {
		return nil, identity.UnavailableError{}
	}
	// Snapshot import may preserve a full-width terminal source version. Such
	// a credential is permanently denied, not a mutable verification target;
	// retaining it must not fabricate a successor version or principal.
	if record.Status == apikey.KeyRevoked && (record.Version == ^uint64(0) || record.AuthorityVersion == ^uint64(0)) {
		return nil, nil
	}
	return &record, nil
}

// Committed routing survives a changed presented secret or absent current key.
// This projection is not authentication: the sole coordinator must still match
// the complete incoming intent before any original result is disclosed.
func (s *Service) retainedVerificationCandidate(ctx context.Context, r apikey.AtomicVerificationRequest) (*apikey.Record, bool, error) {
	var bound, wire []byte
	err := s.pool.Raw().QueryRow(ctx, `SELECT binding,record FROM identity_api_keys.command_effects WHERE command_id=$1 AND tenant_id=$2`, string(r.AttemptID), string(r.TenantID)).Scan(&bound, &wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, nativeError(ctx, err)
	}
	var binding storedBinding
	if len(bound) > 4096 || decodeCanonical(bound, &binding) != nil {
		return nil, false, identity.UnavailableError{}
	}
	if binding.OperationID != "identity.apikey.verify" {
		// The global coordinator claim, not this projection, arbitrates a
		// cross-operation ID collision with the actual incoming command.
		return nil, false, nil
	}
	var effect verificationEffect
	if len(wire) > maximumCommandEffectBytes || decodeCanonical(wire, &effect) != nil || effect.Schema != 1 || effect.Snapshot.Binding != binding || binding.CommandID != identity.CommandID(r.AttemptID) || binding.TenantID != r.TenantID || binding.SchemaID != verificationBindingOperation(identity.CommandBinding(binding)).SchemaID {
		return nil, false, identity.UnavailableError{}
	}
	if binding.ActorKind == authorization.SubjectServiceAccount {
		if len(effect.Snapshot.Record) != 0 || binding.UserID != "" || binding.AnonymousFlowID != string(r.AttemptID) {
			return nil, false, identity.UnavailableError{}
		}
		return nil, true, nil
	}
	original, err := decodeRecord(effect.Snapshot.Record, s.config().Configuration)
	if err != nil || original.ID != apikey.KeyID(binding.ActorID) || original.Owner.Spec().TenantID != r.TenantID || original.Owner.Spec().UserID != binding.UserID || binding.ActorKind != authorization.SubjectAPIKey || !verificationOwnerBinding(original, identity.CommandBinding(binding)) {
		return nil, false, identity.UnavailableError{}
	}
	return &original, true, nil
}

// Preparation survives protected-effect rollback, unlike command_effects.
// Read the existing coordinator's authorized custody, not a second journal or
// today's key version. This restores routing only: Execute must still match
// this request's complete original secret/permission fingerprint before any
// outcome or principal is disclosed.
func (p *verificationPhase) restoreOriginal(ctx context.Context) error {
	kind, target := "identity.user", string(p.binding.UserID)
	if p.binding.UserID == "" {
		kind, target = "identity.anonymous-flow", p.binding.AnonymousFlowID
	}
	q, caller := p.query(), p.caller(kind, target)
	observed, err := p.coordinator.ObserveCommandAdmission(ctx, q, caller)
	if observed.Validate() != nil {
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) {
			return err
		}
	}
	p.refusable = observed.Validate() == nil && (observed.Absent || observed.Record.Outcome == identity.CommitOutcomeNotCommitted)
	if observed.Absent {
		return nil
	}
	feature := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: verificationBindingOperation(p.binding)}
	wire, generation, err := p.coordinator.QueryFeaturePreparation(ctx, q, caller, feature, p)
	defer clear(wire)
	if err != nil {
		return err
	}
	if err := p.restore(ctx, generation, wire); err != nil {
		return err
	}
	p.original, err = p.originalCommand()
	return err
}

// stillRefusable re-reads the attempt's original observation; only a valid
// read showing no claim or a terminal non-commit permits a definite refusal.
func (p *verificationPhase) stillRefusable(ctx context.Context) bool {
	kind, target := "identity.user", string(p.binding.UserID)
	if p.binding.UserID == "" {
		kind, target = "identity.anonymous-flow", p.binding.AnonymousFlowID
	}
	observed, _ := p.coordinator.ObserveCommandAdmission(ctx, p.query(), p.caller(kind, target))
	return observed.Validate() == nil && (observed.Absent || observed.Record.Outcome == identity.CommitOutcomeNotCommitted)
}

func (p *verificationPhase) originalCommand() (identity.Command, error) {
	r, c := p.request, p.service.config()
	b := identity.CommandBinding{CommandID: identity.CommandID(r.AttemptID), TenantID: r.TenantID, ActorKind: authorization.SubjectServiceAccount, ActorID: identity.ActorID(c.Configuration.Spec().ID), AnonymousFlowID: string(r.AttemptID), OperationID: "identity.apikey.verify", SchemaVersion: 1, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, CorrelationID: string(r.AttemptID)}
	if p.candidate != nil {
		b.UserID, b.ActorID, b.ActorKind, b.AnonymousFlowID = p.candidate.Owner.Spec().UserID, identity.ActorID(p.candidate.ID), authorization.SubjectAPIKey, ""
		if p.candidate.Owner.Spec().Kind == apikey.OwnerOrganization {
			b.AnonymousFlowID = string(r.AttemptID)
		}
	}
	op := verificationBindingOperation(b)
	b.SchemaID = op.SchemaID
	p.binding = b
	wire, err := json.Marshal(struct {
		Configuration apikey.ConfigurationSpec
		Candidate     apikey.KeyID
		Pepper        uint32
		Digest        [32]byte
		Permissions   []string
		Debit         uint64
	}{p.service.verificationConfigurationSpec(), r.Candidate, p.presented.PepperVersion, p.presented.Sum, slices.Clone(r.RequiredPermissions), r.DebitAmount})
	if err != nil {
		return identity.Command{}, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	version := uint64(0)
	if p.candidate != nil {
		version = p.candidate.Version
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "apikey.verify.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, {Name: "apikey.verify.key-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: version}}}})
}

func (p *verificationPhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, AnonymousFlowID: b.AnonymousFlowID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID}
}

func (p *verificationPhase) caller(kind, id string) authorization.DecisionContext {
	b := p.binding
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.service.config().PolicyVersion), CorrelationID: string(b.CommandID), Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: b.ActorKind, ID: authorization.SubjectID(b.ActorID)}, Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: authorization.ResourceType(kind), ID: authorization.ResourceID(id)}}}
}

func (p *verificationPhase) plan() (kernel.CommandPlan, error) {
	b := p.binding
	op := verificationBindingOperation(b)
	plan := kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: "authentication_attempt", APIKeyVerification: &kernel.APIKeyVerificationPlan{}}
	event, reductionAudit := reductionLifecycle(p.service.config().Configuration)
	plan.Lifecycle = &kernel.LifecyclePlan{EventType: event}
	target := string(b.AnonymousFlowID)
	events := []string{"identity.api_key.authenticate"}
	if p.candidate != nil {
		plan.SubjectType, target, plan.APIKeyVerification.KeyVersion = "api_key", string(b.ActorID), p.candidate.Version
		events = append(events, reductionAudit)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	for i, event := range events {
		actor := audit.ActorService
		seed, err := builder.Build(audit.RecordInput{OccurredAt: p.service.config().Clock.Now().UTC(), Action: event, Outcome: audit.OutcomeDenied, ReasonCode: "not_authorized", Actor: audit.ActorInput{Kind: actor, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: plan.SubjectType, ID: target}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID, CausationID: string(b.CommandID)}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{NoChange: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": plan.SubjectType, "aggregate.id": target, "aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected"}})
		if err != nil {
			return kernel.CommandPlan{}, err
		}
		digest, err := kernel.FeatureAuditBindingDigest(b, op, plan.SubjectType, seed)
		if err != nil {
			return kernel.CommandPlan{}, err
		}
		plan.Audits = append(plan.Audits, kernel.AuditPlan{EventType: event, EventIndex: uint16(i), SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest})
	}
	return p.coordinator.PrepareFeaturePreparationPlan(p.original, plan)
}

func (s *Service) verificationEffect(ctx context.Context, out apikey.AtomicVerificationResult) (apikey.AtomicVerificationResult, error) {
	var binding, fingerprint, wire []byte
	err := s.pool.Raw().QueryRow(ctx, `SELECT binding,fingerprint,record FROM identity_api_keys.command_effects WHERE command_id=$1 AND tenant_id=$2`, string(out.AttemptID), string(out.Original.TenantID)).Scan(&binding, &fingerprint, &wire)
	if errors.Is(err, pgx.ErrNoRows) && out.Outcome == identity.CommitOutcomeCommitted {
		return apikey.AtomicVerificationResult{}, ErrRetryHorizonExpired
	}
	if err != nil {
		if s.config().Configuration.Spec().Quota == apikey.QuotaTokenBucket {
			return s.unknownVerification(out)
		}
		return out, nativeError(ctx, err)
	}
	var retained storedBinding
	if decodeCanonical(binding, &retained) != nil || !hmac.Equal(fingerprint, out.Fingerprint[:]) {
		return s.unreadableVerification(out)
	}
	b := identity.CommandBinding(retained)
	if (&verificationPhase{binding: b}).query() != out.Original {
		return s.unreadableVerification(out)
	}
	var effect verificationEffect
	if len(wire) > maximumCommandEffectBytes || decodeCanonical(wire, &effect) != nil || effect.Schema != 1 || effect.Snapshot.Binding != retained {
		return s.unreadableVerification(out)
	}
	finite := s.config().Configuration.Spec().Quota == apikey.QuotaTokenBucket
	if effect.Debited && (!effect.Authenticated || effect.Quota == nil) || !finite && (effect.Debited || effect.Quota != nil) || finite && effect.Authenticated && !effect.Debited {
		return s.unreadableVerification(out)
	}
	if effect.Quota != nil {
		if effect.Quota.Validate() != nil || !quotaPolicyWithinCeiling(effect.Quota.TokenBucketPolicy, s.config().Configuration.Spec()) || effect.Quota.ObservedAt.Before(effect.Snapshot.Verified) || !effect.Quota.ObservedAt.Before(effect.Snapshot.Until) {
			return s.unreadableVerification(out)
		}
		out.Quota = effect.Quota
		if effect.Debited {
			out.State = apikey.VerificationAttemptDebited
		}
	}
	// Original command/effect custody survives a configuration transition. It
	// does not authorize an old service to return a principal after adoption.
	// Only supersession may disclose the original receipt, authenticated or
	// denied; a withdrawn configuration or retained row leaves it undisclosed
	// for every profile.
	_, authorityErr := s.configurationAuthority(ctx, out.Original.TenantID)
	superseded := errors.Is(authorityErr, errConfigurationSuperseded)
	if authorityErr != nil && !superseded {
		if errors.Is(authorityErr, apikey.ErrDenied) {
			return s.unknownVerification(out)
		}
		return out, nativeError(ctx, authorityErr)
	}
	if !effect.Authenticated {
		return out, apikey.ErrDenied
	}
	if !finite {
		out.State = apikey.VerificationAttemptNotApplicable
	}
	if superseded {
		return out, apikey.ErrDenied
	}
	now, clockErr := s.primaryTime(ctx)
	configuration := s.config().Configuration
	if s.isRetainedRevision(configuration) {
		policy, err := s.revisionPolicy()
		if err != nil || clockErr != nil {
			return out, apikey.ErrDenied
		}
		configuration, err = policy.ResolveVerification(configuration.Spec().ID, configuration.Spec().Revision, now)
		if err != nil {
			return out, apikey.ErrDenied
		}
	}
	result, err := effect.result(configuration)
	if deadline := configuration.VerificationDeadline(); !deadline.IsZero() {
		result.ValidUntil = minTime(result.ValidUntil, deadline)
	}
	if err == nil && result.Owner.Spec().Kind == apikey.OwnerOrganization && (s.organization == nil || s.organization.repository == nil) {
		return out, apikey.ErrDenied
	}
	if err != nil || clockErr != nil || result.ValidateAt(configuration, now) != nil {
		return out, apikey.ErrDenied
	}
	out.Result = &result
	return out, nil
}

func (s *Service) unreadableVerification(out apikey.AtomicVerificationResult) (apikey.AtomicVerificationResult, error) {
	if s.config().Configuration.Spec().Quota == apikey.QuotaTokenBucket {
		return s.unknownVerification(out)
	}
	return out, identity.UnavailableError{}
}

func (s *Service) unknownVerification(out apikey.AtomicVerificationResult) (apikey.AtomicVerificationResult, error) {
	out.Outcome, out.Result, out.Quota = identity.CommitOutcomeUnknown, nil, nil
	if s.config().Configuration.Spec().Quota == apikey.QuotaTokenBucket {
		out.State = apikey.VerificationAttemptPossibleDebit
		return out, apikey.ErrDebitOutcomeUnknown{AttemptID: out.AttemptID}
	}
	// Unlimited profiles never debit, so an undisclosed outcome is NotDebited;
	// a NotApplicable state would claim a known committed verification.
	out.State = apikey.VerificationAttemptNotDebited
	return out, identity.UnknownCommitError{CommandID: identity.CommandID(out.AttemptID)}
}

// verificationEffect is an existing command_effects projection, not a second
// attempt state machine. Only the original coordinator transaction writes it.
type verificationEffect struct {
	Schema        uint16
	Authenticated bool
	Snapshot      verificationSnapshot
	Record        []byte
	Grant         []string
	Quota         *apikey.QuotaMetadata `json:",omitempty"`
	Debited       bool                  `json:",omitempty"`
}

func (e verificationEffect) result(c apikey.Configuration) (apikey.VerificationResult, error) {
	r, err := decodeRecord(e.Record, c)
	if err != nil {
		return apikey.VerificationResult{}, err
	}
	owner, err := e.Snapshot.owner(r, c)
	if err != nil {
		return apikey.VerificationResult{}, err
	}
	return apikey.VerificationResult{Record: r, Owner: owner, Grant: slices.Clone(e.Grant), PolicyVersion: e.Snapshot.PolicyVersion, ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: r.Owner.Spec().TenantID, ConfigurationID: c.Spec().ID, Version: e.Snapshot.ConfigurationVersion}, ReadStartedAt: e.Snapshot.Started, VerifiedAt: e.Snapshot.Verified, ValidUntil: e.Snapshot.Until}, nil
}

func verificationOwnerBinding(r apikey.Record, b identity.CommandBinding) bool {
	o := r.Owner.Spec()
	if b.ActorKind != authorization.SubjectAPIKey || b.ActorID != identity.ActorID(r.ID) || b.TenantID != o.TenantID {
		return false
	}
	switch o.Kind {
	case apikey.OwnerUser:
		return o.UserID == b.UserID && b.UserID != "" && b.AnonymousFlowID == ""
	case apikey.OwnerOrganization:
		return b.UserID == "" && b.AnonymousFlowID == string(b.CommandID)
	default:
		return false
	}
}

func sameRecord(a, b apikey.Record, c apikey.Configuration) bool {
	x, xe := encodeRecord(a, c)
	y, ye := encodeRecord(b, c)
	return xe == nil && ye == nil && bytes.Equal(x, y)
}
