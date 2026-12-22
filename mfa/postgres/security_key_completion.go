package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// SecurityKeyCompletionFactor is the confirmed security-key factor a native
// MFA completion used: the factor, its protocol credential and the account
// factor generation the original continuation was issued against. It is not
// reusable proof or session authority.
type SecurityKeyCompletionFactor struct {
	TenantID               identity.TenantID
	UserID                 identity.UserID
	FactorID               string
	CredentialID           []byte
	FactorAuthorityVersion uint64
}

// LockedSecurityKeyCompletion borrows the account, original continuation and
// confirmed security-key fences in the exact registered MFA completion owner's
// protected Apply, after the coordinator provisionally consumed the original
// child. The WebAuthn assertion participant verifies the key in the same Work.
// Copies share one serial-use transition; returned or foreign handles deny.
type LockedSecurityKeyCompletion struct{ custody func() *lockedSecurityKeyCompletion }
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
	if err := ctx.Err(); err != nil {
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

const securityKeyCompletionFactorSQL = `SELECT f.factor_id FROM identity_mfa.security_key_factors f
JOIN identity_mfa.factor_references r ON r.tenant_id=f.tenant_id AND r.user_id=f.user_id AND r.factor_id=f.factor_id AND r.method='security-key'
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND f.credential_id=$4 AND f.row_version=2 FOR SHARE OF f`

// LockSecurityKeyCompletion requires the exact security-key assertion
// operation, locks the active user, current factor generation and original
// pending continuation that allows "security-key", and the confirmed factor
// whose protocol credential the assertion names. No signature is verified,
// attempt spent, child finalized or session issued here; the WebAuthn
// assertion participant must be applied in this same Work.
func LockSecurityKeyCompletion(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, factorID string, credentialID []byte) (LockedSecurityKeyCompletion, error) {
	if ctx == nil || owner == nil || len(credentialID) == 0 || len(credentialID) > 1023 {
		return LockedSecurityKeyCompletion{}, invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return LockedSecurityKeyCompletion{}, invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return LockedSecurityKeyCompletion{}, err
	}
	b, plan, err := w.MFACompletionConsumption(owner)
	if err != nil || b.Command.OperationID != "identity.mfa.security-key-assert-verify" {
		return LockedSecurityKeyCompletion{}, invalidAuthority()
	}
	store := completionTOTPStore(w)
	shared := kernel.MFATOTPAttemptBinding{Command: b.Command, Plan: plan, Fingerprint: b.Fingerprint, Generation: b.Generation}
	c, _, err := lockMFAAttemptContinuation(ctx, store, shared, "security-key")
	if err != nil {
		return LockedSecurityKeyCompletion{}, err
	}
	var locked string
	if err := store.query(ctx, securityKeyCompletionFactorSQL, []any{string(b.Command.TenantID), string(plan.UserID), factorID, credentialID}, &locked); err != nil {
		return LockedSecurityKeyCompletion{}, attemptStoreError(ctx, err)
	}
	if locked != factorID {
		return LockedSecurityKeyCompletion{}, identity.ForbiddenError{}
	}
	factor := SecurityKeyCompletionFactor{TenantID: b.Command.TenantID, UserID: plan.UserID, FactorID: factorID, CredentialID: bytes.Clone(credentialID), FactorAuthorityVersion: plan.FactorVersion}
	p := &lockedSecurityKeyCompletion{work: w, owner: owner, command: command, binding: b, plan: plan, factor: factor, continuation: c}
	return LockedSecurityKeyCompletion{custody: func() *lockedSecurityKeyCompletion { return p }}, nil
}

// RecordSecurityKeyCompletion spends one shared attempt and completes the
// original continuation after the WebAuthn assertion participant applied in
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
	next, err := p.continuation.RecordAttempt("security-key", now, s.Version)
	if err != nil {
		return err
	}
	n, err := next.Bindings()
	if err != nil {
		return err
	}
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
	return ctx.Err()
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
AND a.version=$9::numeric AND a.active_factors BETWEEN 1 AND 64 AND u.status='active'
AND j.state='committed' AND NOT k.retired AND k.fingerprint=c.origin_fingerprint AND j.generation=c.origin_generation
AND c.expires_at>clock_timestamp()`, []any{string(s.TenantID), string(s.SubjectID), string(s.ID), strconv.FormatUint(s.Version+1, 10), int32(s.AttemptsRemaining - 1), p.plan.ScopeDigest[:], p.factor.FactorID, p.factor.CredentialID, strconv.FormatUint(p.factor.FactorAuthorityVersion, 10)}, &primary, &now)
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
	return s, factor, id, ctx.Err()
}
