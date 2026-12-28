package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

// SecurityKeyCompletionFactor is the confirmed security-key factor a native
// MFA completion used: the factor, its protocol credential and the account
// factor generation the original continuation was issued against. It is not
// reusable proof or session authority.
type SecurityKeyCompletionFactor struct {
	TenantID     identity.TenantID
	UserID       identity.UserID
	FactorID     string
	CredentialID []byte
	// EnrollmentVersion is the confirmed factor row's version.
	EnrollmentVersion      uint64
	FactorAuthorityVersion uint64
}

// Format redacts the factor and credential correlation.
func (SecurityKeyCompletionFactor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyCompletionFactor(redacted)"))
}

// LogValue redacts the factor and credential correlation in structured logs.
func (SecurityKeyCompletionFactor) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.SecurityKeyCompletionFactor(redacted)")
}

// MarshalJSON denies implicit export of the credential correlation.
func (SecurityKeyCompletionFactor) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// LockedSecurityKeyCompletion borrows the account, original continuation and
// confirmed security-key fences in the exact registered MFA completion owner's
// protected Apply, after the coordinator provisionally consumed the original
// child. The WebAuthn assertion participant verifies the key in the same Work.
// Copies share one serial-use transition; returned or foreign handles deny.
type LockedSecurityKeyCompletion struct {
	custody func() *lockedSecurityKeyCompletion
}
type lockedSecurityKeyCompletion struct {
	work         kernel.Work
	owner        kernel.MFACompletionContributor
	command      identity.Command
	binding      kernel.CapabilityReservationBinding
	plan         kernel.MFACompletionPlan
	factor       SecurityKeyCompletionFactor
	continuation mfa.PartialAuthContinuation
	recorded     bool
}

// Format redacts borrowed authority and factor/credential correlation.
func (LockedSecurityKeyCompletion) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.LockedSecurityKeyCompletion(redacted)"))
}

// MarshalJSON denies export of borrowed transactional custody.
func (LockedSecurityKeyCompletion) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText denies export of borrowed transactional custody.
func (LockedSecurityKeyCompletion) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

func (c LockedSecurityKeyCompletion) live(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, recorded bool) (*lockedSecurityKeyCompletion, error) {
	if ctx == nil || c.custody == nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	p := c.custody()
	if p == nil || p.recorded != recorded || w != p.work || owner != p.owner || command != p.command {
		return nil, invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return nil, err
	}
	b, plan, err := w.MFACompletionConsumption(owner)
	if err != nil || b != p.binding || plan != p.plan {
		return nil, invalidAuthority()
	}
	return p, nil
}

// The confirmed factor must name the credential the assertion verified, and
// that credential must carry its own security-key registration provenance (a
// non-resident MFA register-verify effect matching the current key), so a
// primary passkey can never pass as a security-key factor.
const securityKeyCompletionFactorSQL = `SELECT f.factor_id,f.row_version::text FROM identity_mfa.security_key_factors f
JOIN identity_mfa.factor_references r ON r.tenant_id=f.tenant_id AND r.user_id=f.user_id AND r.factor_id=f.factor_id AND r.method='security-key'
JOIN webauthn.credentials c ON c.tenant_id=f.tenant_id AND c.user_id=f.user_id AND c.credential_id=f.credential_id AND COALESCE(c.record->>'PublicKey','')<>''
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND f.credential_id=$4 AND f.row_version=2
AND EXISTS(SELECT 1 FROM webauthn.effects e WHERE e.tenant_id=f.tenant_id AND e.user_id=f.user_id AND e.anonymous_flow_id IS NULL
 AND e.purpose='identity.mfa.security-key-register-verify' AND e.before_credential IS NULL AND e.after_credential->>'ID'=$5
 AND e.after_credential->'PublicKey'=c.record->'PublicKey' AND e.after_credential->'Algorithm'=c.record->'Algorithm'
 AND e.ceremony->'Intent'->>'Kind'='create' AND COALESCE(e.ceremony->'Intent'->>'ResidentKeyRequired','false')='false')
FOR SHARE OF f,c`

// LockSecurityKeyCompletion requires the exact security-key assertion
// operation and derives the credential from the genuine verified assertion
// itself: input is the WebAuthn transition the root verifier produced, and its
// protocol digest must be the one this command binds. It locks the active user,
// current factor generation, the original pending continuation that allows
// "security-key" and the confirmed factor whose credential that assertion
// verified. No signature is verified, attempt spent, child finalized or session
// issued here; the WebAuthn assertion participant must be applied in this Work.
func LockSecurityKeyCompletion(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, factorID string, input webauthn.AssertionTransition, store *webauthnpg.Store) (LockedSecurityKeyCompletion, error) {
	if ctx == nil || owner == nil || store == nil {
		return LockedSecurityKeyCompletion{}, invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return LockedSecurityKeyCompletion{}, invalidAuthority()
	}
	m, err := input.Mutation()
	if err != nil || len(m.Before.ID) == 0 || len(m.Before.ID) > 1023 || !bytes.Equal(m.Before.ID, m.After.ID) {
		return LockedSecurityKeyCompletion{}, invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return LockedSecurityKeyCompletion{}, err
	}
	b, plan, err := w.MFACompletionConsumption(owner)
	if err != nil || b.Command.OperationID != "identity.mfa.security-key-assert-verify" || m.Before.TenantID != b.Command.TenantID || m.Before.UserID != plan.UserID {
		return LockedSecurityKeyCompletion{}, invalidAuthority()
	}
	// Rebind the command's protocol digest to this exact assertion: a separate
	// finalization over the same transition validates against the command.
	bound, err := store.SecurityKeyAssertionFinalization(input, webauthnpg.SecurityKeyContinuationScope{ContinuationID: plan.ID, PreAuthID: identity.PreAuthTransactionID(b.Command.AnonymousFlowID)})
	if err != nil {
		return LockedSecurityKeyCompletion{}, identity.ForbiddenError{}
	}
	_, feature, life, err := w.FeatureScope(owner)
	if err != nil {
		return LockedSecurityKeyCompletion{}, err
	}
	if err := bound.Validate(command, kernel.CommandPlan{Feature: &feature, Lifecycle: &life, MFACompletion: &plan}); err != nil {
		return LockedSecurityKeyCompletion{}, identity.ForbiddenError{}
	}
	credentialID := bytes.Clone(m.Before.ID)
	store2 := completionTOTPStore(w)
	shared := kernel.MFATOTPAttemptBinding{Command: b.Command, Plan: plan, Fingerprint: b.Fingerprint, Generation: b.Generation}
	c, _, err := lockMFAAttemptContinuation(ctx, store2, shared, "security-key")
	if err != nil {
		return LockedSecurityKeyCompletion{}, err
	}
	var locked, enrollment string
	if err := store2.query(ctx, securityKeyCompletionFactorSQL, []any{string(b.Command.TenantID), string(plan.UserID), factorID, credentialID, base64.StdEncoding.EncodeToString(credentialID)}, &locked, &enrollment); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LockedSecurityKeyCompletion{}, identity.ForbiddenError{}
		}
		return LockedSecurityKeyCompletion{}, attemptStoreError(ctx, err)
	}
	version, err := strconv.ParseUint(enrollment, 10, 64)
	if locked != factorID || err != nil || version == 0 {
		return LockedSecurityKeyCompletion{}, identity.ForbiddenError{}
	}
	factor := SecurityKeyCompletionFactor{TenantID: b.Command.TenantID, UserID: plan.UserID, FactorID: factorID, CredentialID: credentialID, EnrollmentVersion: version, FactorAuthorityVersion: plan.FactorVersion}
	p := &lockedSecurityKeyCompletion{work: w, owner: owner, command: command, binding: b, plan: plan, factor: factor, continuation: c}
	return LockedSecurityKeyCompletion{custody: func() *lockedSecurityKeyCompletion { return p }}, nil
}

// RecordSecurityKeyCompletion completes the original continuation, without
// charging another attempt (its options already paid one), after the WebAuthn assertion participant applied in
// this same Work. Counter and ceremony replay state stay with the WebAuthn
// owner. Errors abort all provisional effects; a handle records once.
func RecordSecurityKeyCompletion(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, c LockedSecurityKeyCompletion) error {
	p, err := c.live(ctx, w, owner, command, false)
	if err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	s, err := p.continuation.Bindings()
	if err != nil {
		return err
	}
	// The attempt was already charged when this ceremony's options were
	// issued, so completion records the terminal transition without charging
	// a second attempt.
	if err := p.continuation.RequirePending(now); err != nil {
		return err
	}
	// Only a continuation whose options round was charged can complete: the
	// options step moves it to Challenged, and MaxAttempts must leave that
	// round one attempt to spare.
	if !slices.Contains(s.AllowedMethods, "security-key") || s.State != mfa.Challenged || s.MaxAttempts < 2 {
		return identity.ForbiddenError{}
	}
	n := s
	n.Version++
	n.State = mfa.Completed
	if _, err := mfa.NewPartialAuthContinuation(n); err != nil {
		return err
	}
	count, err := w.Exec(ctx, `UPDATE identity_mfa.continuations SET state=3,version=$4::numeric,attempts_remaining=$5
WHERE tenant_id=$1 AND user_id=$2 AND continuation_id=$3 AND scope_digest=$6 AND version=$7::numeric AND state=$8 AND attempts_remaining=$9 AND expires_at>clock_timestamp()`,
		string(s.TenantID), string(s.SubjectID), string(s.ID), strconv.FormatUint(n.Version, 10), int32(n.AttemptsRemaining), p.plan.ScopeDigest[:], strconv.FormatUint(s.Version, 10), int16(s.State), int32(s.AttemptsRemaining))
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if count != 1 {
		return identity.ForbiddenError{}
	}
	p.recorded = true
	return identity.CallerCause(ctx)
}

// RequireRecordedSecurityKeyCompletion proves this same live Work's completed
// continuation before session persistence and returns the original scope, the
// confirmed factor and the durable original primary command for session
// mapping. These projections are not reusable proof; the session owner still
// admits original primary/browser and current policy in the same Work.
func RequireRecordedSecurityKeyCompletion(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, c LockedSecurityKeyCompletion) (mfa.ContinuationSpec, SecurityKeyCompletionFactor, identity.CommandID, error) {
	bad := func(err error) (mfa.ContinuationSpec, SecurityKeyCompletionFactor, identity.CommandID, error) {
		return mfa.ContinuationSpec{}, SecurityKeyCompletionFactor{}, "", err
	}
	p, err := c.live(ctx, w, owner, command, true)
	if err != nil {
		return bad(err)
	}
	s, err := p.continuation.Bindings()
	if err != nil {
		return bad(err)
	}
	var primary []byte
	var now time.Time
	err = completionTOTPStore(w).query(ctx, `SELECT c.origin_command_id,clock_timestamp()
FROM identity_mfa.continuations c
JOIN identity_mfa.security_key_factors f ON f.tenant_id=c.tenant_id AND f.user_id=c.user_id
JOIN identity_mfa.factor_authorities a ON a.tenant_id=c.tenant_id AND a.user_id=c.user_id
JOIN identity.users u ON u.tenant_id=c.tenant_id AND u.user_id=c.user_id
JOIN identity.commands j ON j.tenant_id=c.tenant_id AND j.command_id=c.origin_command_id AND j.purpose=c.origin_purpose
JOIN identity.identity_command_id_claims k ON k.command_id=j.command_id AND k.tenant_id=j.tenant_id AND k.purpose=j.purpose
WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.continuation_id=$3 AND c.state=3 AND c.version=$4::numeric AND c.attempts_remaining=$5 AND c.scope_digest=$6
AND f.factor_id=$7 AND f.credential_id=$8 AND f.row_version=2
AND EXISTS(SELECT 1 FROM webauthn.effects e WHERE e.command_id=$10 AND e.tenant_id=c.tenant_id AND e.purpose='identity.mfa.security-key-assert-verify' AND e.after_credential->>'ID'=$11 AND e.before_credential->>'ID'=$11)
AND a.version=$9::numeric AND a.active_factors BETWEEN 1 AND 64 AND u.status='active'
AND `+continuationOriginLiveSQL+` AND NOT k.retired AND k.fingerprint=c.origin_fingerprint AND j.generation=c.origin_generation
AND c.expires_at>clock_timestamp()`, []any{string(s.TenantID), string(s.SubjectID), string(s.ID), strconv.FormatUint(s.Version+1, 10), int32(s.AttemptsRemaining), p.plan.ScopeDigest[:], p.factor.FactorID, p.factor.CredentialID, strconv.FormatUint(p.factor.FactorAuthorityVersion, 10), string(p.binding.Command.CommandID), base64.StdEncoding.EncodeToString(p.factor.CredentialID)}, &primary, &now)
	if err != nil {
		return bad(attemptStoreError(ctx, err))
	}
	if len(primary) != 16 || p.continuation.RequirePending(now) != nil {
		return bad(identity.ForbiddenError{})
	}
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(primary))
	if err != nil {
		return bad(identity.ForbiddenError{})
	}
	factor := p.factor
	factor.CredentialID = bytes.Clone(factor.CredentialID)
	if !completableOAuthSpec(s) {
		return mfa.ContinuationSpec{}, SecurityKeyCompletionFactor{}, "", identity.ForbiddenError{}
	}
	return s, factor, id, identity.CallerCause(ctx)
}

// SpendSecurityKeyOptionsAttempt spends one attempt of the original pending
// continuation that allows "security-key" each time identified assertion
// options are issued for it, in that options command's own Work, like TOTP's
// wrong-code path. It caps both failed tries and ceremony churn. The last
// attempt is never spent: a round at one remaining attempt is refused, so at
// most MaxAttempts-1 rounds are issued and each can still complete.
// plan names the continuation exactly as the completion child will. The
// options owner must call it in protected Apply and propagate every error.
func SpendSecurityKeyOptionsAttempt(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, plan kernel.MFACompletionPlan) error {
	if ctx == nil || owner == nil {
		return invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, feature, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || b.OperationID != "identity.mfa.security-key-assert-options" ||
		b.AnonymousFlowID == "" || b.UserID != "" || plan.UserID == "" || plan.ID == "" {
		return invalidAuthority()
	}
	store := completionTOTPStore(w)
	c, now, err := lockMFAAttemptContinuation(ctx, store, kernel.MFATOTPAttemptBinding{Command: b, Plan: plan}, "security-key")
	if err != nil {
		return err
	}
	// Completion charges no attempt of its own, so the continuation must stay
	// pending after this charge: the last remaining attempt is never spent on
	// options, and a round that would spend it is refused. MaxAttempts-1
	// option rounds can each still complete.
	spec, err := c.Bindings()
	if err != nil {
		return invalidAuthority()
	}
	if spec.MaxAttempts < 2 || spec.AttemptsRemaining <= 1 {
		return identity.ForbiddenError{}
	}
	return spendMFAAttempt(ctx, store, c, now, "security-key")
}
