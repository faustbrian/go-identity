package mfapostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

// securityKeyRemovalTarget is the confirmed key a removal names, as read
// before the command: its credential and protocol scope, the confirmed row
// version, the enrollment's creation time, and the account generation and
// active-factor count. Protected Work fences every part again.
type securityKeyRemovalTarget struct {
	CredentialID     []byte
	RPID             string
	Version          uint64
	CreatedAt        time.Time
	AuthorityVersion uint64
	Active           uint64
}

// securityKeyFactorUpdatePhase is one removal invocation's registered
// participant.
type securityKeyFactorUpdatePhase struct {
	state        *securityKeyFactorUpdateState
	request      mfa.FactorUpdateRequest
	user         identity.UserID
	primary      SecurityKeyStepUpPrimary
	record       factorVerificationRecord
	target       securityKeyRemovalTarget
	sessionID    string
	until        time.Time
	createdAt    time.Time
	coordinator  *kernel.Coordinator
	contributors []kernel.ContributorDescriptor
	removal      *webauthnpg.SecurityKeySelfRemoval
	binding      identity.CommandBinding
	command      identity.Command
	counters     kernel.CommandCounterPlan
	risk         *risk.ProtectedProviderAdmission
	result       mfa.FactorProjection
	applied      bool
}

func (*securityKeyFactorUpdatePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func (*securityKeyFactorUpdatePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyFactorUpdateOperation()}
}

func (p *securityKeyFactorUpdatePhase) last() bool { return p.target.Active == 1 }

func (p *securityKeyFactorUpdatePhase) lifecycle() kernel.LifecyclePlan {
	v := p.target.AuthorityVersion
	return kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: v, AfterVersion: v + 1}
}

// load binds the authenticated session, authenticates the signed proof for
// this session, purpose and target, and reads the confirmed key and the
// account's factor authority. Every refusal here precedes any write.
func (p *securityKeyFactorUpdatePhase) load(ctx context.Context) error {
	state, r := p.state, p.request
	step := state.stepup.config
	op := securityKeyFactorUpdateOperation()
	original, err := p.primary.Original()
	if err != nil {
		return err
	}
	s, err := original.Bindings()
	if err != nil || s.TenantID != r.TenantID || s.UserID != p.user || s.SessionID == "" || s.Version == 0 {
		return identity.ForbiddenError{}
	}
	if p.until, err = p.primary.Deadline(); err != nil {
		return err
	}
	p.record, err = state.source.readRecord(ctx, r.FactorProof.ID)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidProof) {
			return identity.ProofDeniedError{}
		}
		return err
	}
	rec := p.record
	if rec.FactorAuthorityVersion == 0 || rec.FactorAuthorityVersion == math.MaxUint64 {
		return identity.ForbiddenError{}
	}
	// The proof must be this session's, for factor management, naming
	// exactly the key being removed and no organization. The key that
	// asserted it may be any of the caller's confirmed keys (fence checks
	// it in the Work), so a key the user still holds can remove a lost one.
	if rec.Original.Proof.Proof.ID != r.FactorProof.ID || rec.Original.Proof.SessionID != s.SessionID || rec.Original.Proof.SessionVersion != s.Version ||
		rec.TargetFactorID != string(r.FactorID) || rec.OrganizationID != "" || rec.Original.Issuer != step.Issuer || rec.Original.Environment != step.Environment {
		return identity.ProofDeniedError{}
	}
	proof := auth.ReauthenticationProof{Proof: r.FactorProof, SessionID: s.SessionID, SessionVersion: s.Version, Action: op.OperationID}
	use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(s.TenantID), Subject: string(s.UserID), Purpose: auth.Purpose(op.OperationID), Audience: step.Audience}, SessionID: s.SessionID, SessionVersion: s.Version, Action: op.OperationID, MaximumAge: state.config.MaximumAge}
	if err := state.validator.ValidateReauthenticationProof(ctx, proof, use); err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		if factorProofDenial(err) {
			return identity.ProofDeniedError{}
		}
		return identity.UnavailableError{}
	}
	if p.target, err = readSecurityKeyRemovalTarget(ctx, state, r.TenantID, p.user, r.FactorID); err != nil {
		return err
	}
	if p.target.Version != r.ExpectedVersion {
		return identity.ConflictError{}
	}
	if p.target.RPID != step.Protocol.RelyingParty.ID || p.target.AuthorityVersion != rec.FactorAuthorityVersion {
		return identity.ForbiddenError{}
	}
	// Removing the last active factor keeps a recovery path only through the
	// selected email recovery; without it the removal is refused here.
	if p.last() && !state.removalConfigured() {
		return identity.ForbiddenError{}
	}
	now, err := securityKeyDatabaseTime(ctx, state.stepup.pool)
	if err != nil {
		return err
	}
	if !now.Before(p.until) {
		return identity.ProofDeniedError{}
	}
	for _, candidate := range []time.Time{rec.Original.Proof.Proof.ExpiresAt, rec.Original.Proof.Proof.IssuedAt.Add(state.config.MaximumAge), s.Authentication.Proof.IssuedAt.Add(state.config.PrimaryMaximumAge)} {
		if candidate.Before(p.until) {
			p.until = candidate
		}
	}
	// A primary proof stamped more than identity.MaximumStampLead ahead of
	// database time is a clock fault and stays retryable.
	at, err := sessionStampAt(now, s.Authentication.Proof.IssuedAt)
	if err != nil {
		return err
	}
	// An expired or too-old proof, or primary authentication older than
	// PrimaryMaximumAge, cannot succeed on retry: reauthenticate.
	if !now.Before(p.until) || !at.Before(p.until) {
		return identity.ProofDeniedError{}
	}
	p.sessionID, p.createdAt = s.SessionID, now
	return nil
}

// readSecurityKeyRemovalTarget reads the caller's named confirmed key with a
// live public key for an active user, and the account's factor authority.
func readSecurityKeyRemovalTarget(ctx context.Context, state *securityKeyFactorUpdateState, tenant identity.TenantID, user identity.UserID, factor mfa.FactorID) (securityKeyRemovalTarget, error) {
	var out securityKeyRemovalTarget
	var version, authority string
	var active int32
	err := state.stepup.pool.Raw().QueryRow(ctx, securityKeyRemovalTargetSQL, string(tenant), string(user), string(factor)).Scan(&out.CredentialID, &out.RPID, &out.CreatedAt, &version, &authority, &active)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return out, cause
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return out, identity.ForbiddenError{}
		}
		return out, identity.UnavailableError{}
	}
	v, verr := strconv.ParseUint(version, 10, 64)
	a, aerr := strconv.ParseUint(authority, 10, 64)
	if verr != nil || aerr != nil || v == 0 || v == math.MaxUint64 || a == 0 || a == math.MaxUint64 || active < 1 || active > 64 || len(out.CredentialID) == 0 || len(out.CredentialID) > 1023 || out.RPID == "" {
		return securityKeyRemovalTarget{}, identity.ForbiddenError{}
	}
	out.Version, out.AuthorityVersion, out.Active = v, a, uint64(active)
	out.CredentialID, out.CreatedAt = bytes.Clone(out.CredentialID), out.CreatedAt.UTC()
	return out, nil
}

const securityKeyRemovalTargetSQL = `SELECT f.credential_id,e.rp_id,e.created_at,f.row_version::text,a.version::text,a.active_factors
FROM identity_mfa.security_key_factors f
JOIN identity_mfa.security_key_enrollments e ON e.tenant_id=f.tenant_id AND e.user_id=f.user_id AND e.factor_id=f.factor_id
JOIN webauthn.credentials w ON w.tenant_id=f.tenant_id AND w.user_id=f.user_id AND w.credential_id=f.credential_id AND w.rp_id=e.rp_id AND COALESCE(w.record->>'PublicKey','')<>''
JOIN identity_mfa.factor_authorities a ON a.tenant_id=f.tenant_id AND a.user_id=f.user_id
JOIN identity.users u ON u.tenant_id=f.tenant_id AND u.user_id=f.user_id
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND u.status='active'`

// fields are the command's removal bindings: the target and its fences, the
// consumed proof, the generation and active-factor move and, for a
// last-factor removal, the email recovery identity it keeps.
func (p *securityKeyFactorUpdatePhase) fields() ([]identity.FeatureField, error) {
	wire, err := encodeSecurityKeyFactorVerificationRecord(p.record)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(wire)
	clear(wire)
	credential := sha256.Sum256(p.target.CredentialID)
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	data := func(name string, value []byte) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: value}}
	}
	l := p.lifecycle()
	fields := []identity.FeatureField{
		number("factor.action", uint64(mfa.Remove)),
		text("factor.target", string(p.request.FactorID)),
		number("factor.target-version", p.target.Version),
		data("factor.credential", credential[:]),
		text("factor.proof", string(p.record.Original.Proof.Proof.ID)),
		data("factor.proof-record", digest[:]),
		number("factor.before", l.BeforeVersion),
		number("factor.after", l.AfterVersion),
		number("factor.active", p.target.Active),
	}
	if p.last() {
		recovery := p.state.config.RemovalRecovery.FactorRemovalRecoveryIdentity()
		if recovery == ([32]byte{}) {
			return nil, identity.ForbiddenError{}
		}
		fields = append(fields, number("factor.recovery-path", uint64(auth.RecoveryPathEmail)), data("factor.recovery", recovery[:]))
	}
	return fields, nil
}

// run builds the session-bound command, admits its counters and protected
// risk once, and executes it in one Work.
func (p *securityKeyFactorUpdatePhase) run(ctx context.Context, id identity.CommandID) (identity.CommandResult, error) {
	step := p.state.stepup.config
	op := securityKeyFactorUpdateOperation()
	b := identity.CommandBinding{CommandID: id, TenantID: p.request.TenantID, UserID: p.user, ActorID: identity.ActorID(p.user), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: step.PolicyID, PolicyVersion: step.PolicyVersion, CorrelationID: string(id), RecordID: string(p.user)}
	fields, err := p.fields()
	if err != nil {
		return identity.CommandResult{}, err
	}
	command, err := p.primary.Command(b, fields)
	if err != nil {
		return identity.CommandResult{}, err
	}
	command, counters, err := p.state.stepup.counters.PrepareCommandCounters(command, risk.Subject{User: string(b.UserID), Session: p.sessionID, Network: p.request.Network}, p.createdAt)
	if err != nil {
		return identity.CommandResult{}, err
	}
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID)}
	assessment, err := step.Risk.Evaluation.EvaluateProtectedProviders(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing})
	if err != nil {
		return identity.CommandResult{}, enrollmentReadError(ctx)
	}
	admission, err := p.state.stepup.custody.Prepare(ctx, assessment, scope)
	if err != nil {
		return identity.CommandResult{}, err
	}
	now, err := securityKeyDatabaseTime(ctx, p.state.stepup.pool)
	if err != nil {
		return identity.CommandResult{}, err
	}
	if err := admission.CheckAt(ctx, now); err != nil {
		return identity.CommandResult{}, err
	}
	removal, err := step.Store.SecurityKeySelfRemoval(webauthnpg.SecurityKeySelfRemovalRequest{
		Context: webauthn.CeremonyContext{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, CorrelationID: b.CorrelationID},
		RPID:    p.target.RPID, CredentialID: p.target.CredentialID,
	})
	if err != nil {
		return identity.CommandResult{}, invalidAuthority()
	}
	p.binding, p.command, p.counters, p.risk, p.removal = b, command, counters, &admission, removal
	subject := securityKeyFeatureSubject{kind: "user", id: string(b.UserID), actor: audit.ActorHuman}
	return runSecurityKeyFeatureFor(ctx, p.coordinator, p.contributors, p, b, command, op, p.lifecycle(), &p.counters, p.createdAt, subject, nil)
}

func (p *securityKeyFactorUpdatePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.removal == nil || c != p.command || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: securityKeyFactorUpdateOperation()}) ||
		plan.SubjectType != "user" || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || plan.CommandCounters == nil || *plan.CommandCounters != p.counters ||
		plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil || plan.RiskEvidence != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil || len(plan.Audits) != 1 {
		return invalidAuthority()
	}
	if a := plan.Audits[0]; !a.Required || a.EventType != securityKeyFactorUpdateOperation().OperationID || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" {
		return invalidAuthority()
	}
	return p.removal.Validate(c, plan)
}

// fence repeats, in the command's Work, every authority the removal rests
// on: the current session, the proof's own still-confirmed key at the
// proof's generation, the unused proof for this exact target, the proof's
// freshness and the protected risk admission.
func (p *securityKeyFactorUpdatePhase) fence(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return err
	}
	b, rec := p.binding, p.record
	if err := requireSecurityKeySessionFactor(ctx, w, b, b.UserID, rec.Original.CredentialID, SecurityKeySessionFactorState{EnrollmentVersion: rec.Original.CredentialVersion, AuthorityVersion: rec.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := lockNativeFactorVerificationUse(ctx, w, rec, b, false, factorProofSecurityKey); err != nil {
		return err
	}
	return p.checkFresh(ctx, w)
}

// checkFresh rechecks the original proof and the frozen deadline with
// database time, and the protected risk admission.
func (p *securityKeyFactorUpdatePhase) checkFresh(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	b, proof := p.binding, p.record.Original.Proof
	use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(b.TenantID), Subject: string(b.UserID), Purpose: auth.Purpose(b.OperationID), Audience: p.state.stepup.config.Audience, Now: now}, SessionID: proof.SessionID, SessionVersion: proof.SessionVersion, Action: b.OperationID, MaximumAge: p.state.config.MaximumAge}
	if proof.Validate(use) != nil || !now.Before(p.until) {
		return identity.ForbiddenError{}
	}
	return p.risk.CheckAt(ctx, now)
}

// ApplyFeature fences every authority, then in the command's one Work
// erases the confirmed factor and its enrollment, revokes the WebAuthn
// credential, consumes the proof, revokes the subject's sessions, advances
// the account generation, lowers the active-factor count and records the
// effect.
func (p *securityKeyFactorUpdatePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if p == nil || p.removal == nil || c != p.command {
		return zero, invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return zero, err
	}
	if err := p.fence(ctx, w, c); err != nil {
		return zero, err
	}
	b, t, l := p.binding, p.target, p.lifecycle()
	tenant, user, factor := string(b.TenantID), string(b.UserID), string(p.request.FactorID)
	var credential []byte
	var rpID, version string
	if err := completionTOTPStore(w).query(ctx, securityKeyRemovalLockSQL, []any{tenant, user, factor}, &credential, &rpID, &version); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return zero, identity.ForbiddenError{}
		}
		return zero, attemptStoreError(ctx, err)
	}
	if !bytes.Equal(credential, t.CredentialID) || rpID != t.RPID || version != strconv.FormatUint(t.Version, 10) {
		return zero, identity.ConflictError{}
	}
	var active int32
	if err := completionTOTPStore(w).query(ctx, `SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric FOR UPDATE`, []any{tenant, user, strconv.FormatUint(l.BeforeVersion, 10)}, &active); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return zero, identity.ForbiddenError{}
		}
		return zero, attemptStoreError(ctx, err)
	}
	if uint64(active) != t.Active {
		return zero, identity.ConflictError{}
	}
	if p.last() {
		if err := p.state.config.RemovalRecovery.CheckFactorRemovalRecovery(ctx, w, p, c); err != nil {
			return zero, err
		}
	}
	for _, sql := range []string{securityKeyRemovalFactorEraseSQL, securityKeyRemovalEnrollmentEraseSQL} {
		n, err := w.Exec(ctx, sql, tenant, user, factor)
		if err != nil {
			return zero, err
		}
		if n != 1 {
			return zero, identity.ConflictError{}
		}
	}
	if err := p.removal.Apply(ctx, w, p, c); err != nil {
		return zero, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return zero, invalidAuthority()
	}
	proofID := string(p.record.Original.Proof.Proof.ID)
	n, err := w.Exec(ctx, `UPDATE identity_mfa.security_key_factor_verifications SET used_command_id=$4,used_purpose=$5,used_at=$6 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND target_factor_id=$7 AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL`, tenant, user, proofID, id, b.OperationID, now, factor)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	if _, err := w.Exec(ctx, `UPDATE identity_mfa.recovery_sets SET state=3,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state<>3`, tenant, user, factor); err != nil {
		return zero, err
	}
	if err := p.state.config.Sessions.Apply(ctx, w, p, c); err != nil {
		return zero, err
	}
	n, err = w.Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=active_factors-1 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric AND active_factors=$4`, tenant, user, strconv.FormatUint(l.BeforeVersion, 10), int32(t.Active))
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	var recovery []byte
	if p.last() {
		kept := p.state.config.RemovalRecovery.FactorRemovalRecoveryIdentity()
		recovery = kept[:]
	}
	n, err = w.Exec(ctx, `INSERT INTO identity_mfa.security_key_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_authority,after_authority,active_before,active_after,proof_id,recovery_identity) VALUES($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8,$9,$10,$11)`,
		tenant, user, id, b.OperationID, factor, strconv.FormatUint(l.BeforeVersion, 10), strconv.FormatUint(l.AfterVersion, 10), int16(t.Active), int16(t.Active-1), proofID, recovery)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return zero, err
	}
	p.result = mfa.FactorProjection{ID: p.request.FactorID, Method: "security-key", State: mfa.FactorRevoked, CreatedAt: t.CreatedAt, Version: t.Version + 1}
	p.applied = true
	return identity.FeatureReceipt{Operation: securityKeyFactorUpdateOperation(), BeforeVersion: l.BeforeVersion, AfterVersion: l.AfterVersion}, nil
}

const securityKeyRemovalLockSQL = `SELECT f.credential_id,e.rp_id,f.row_version::text FROM identity_mfa.security_key_factors f JOIN identity_mfa.security_key_enrollments e USING(tenant_id,user_id,factor_id) WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 FOR UPDATE OF f,e`
const securityKeyRemovalFactorEraseSQL = `DELETE FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`
const securityKeyRemovalEnrollmentEraseSQL = `DELETE FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`

// CheckFeatureCommit repeats the removal's final state in the precommit:
// the proof consumed by this command, the WebAuthn credential revoked, the
// sessions revoked, the factor and enrollment absent with the reference
// kept, the advanced generation and count, the kept email recovery for a
// last-factor removal, the exact effect row and the frozen deadline.
func (p *securityKeyFactorUpdatePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p == nil || p.removal == nil || c != p.command {
		return invalidAuthority()
	}
	b, t, l := p.binding, p.target, p.lifecycle()
	if err := lockNativeFactorVerificationUse(ctx, w, p.record, b, true, factorProofSecurityKey); err != nil {
		return err
	}
	if err := p.removal.Check(ctx, w, p, c); err != nil {
		return err
	}
	if err := p.state.config.Sessions.Check(ctx, w, p, c); err != nil {
		return err
	}
	state, err := readFactorAuthority(ctx, w, b, b.UserID, l.AfterVersion)
	if err != nil {
		return err
	}
	if p.last() {
		if state.RequireEmailRecovery(b.TenantID, b.UserID) != nil {
			return identity.ForbiddenError{}
		}
		if err := p.state.config.RemovalRecovery.CheckFactorRemovalRecovery(ctx, w, p, c); err != nil {
			return err
		}
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return invalidAuthority()
	}
	var final bool
	if err := completionTOTPStore(w).query(ctx, securityKeyRemovalFinalSQL, []any{string(b.TenantID), string(b.UserID), string(p.request.FactorID), id, b.OperationID, strconv.FormatUint(l.BeforeVersion, 10), int16(t.Active), string(p.record.Original.Proof.Proof.ID), strconv.FormatUint(l.AfterVersion, 10), p.last()}, &final); err != nil {
		return attemptStoreError(ctx, err)
	}
	if !final {
		return identity.ForbiddenError{}
	}
	return p.checkFresh(ctx, w)
}

const securityKeyRemovalFinalSQL = `SELECT NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3)
AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3)
AND EXISTS(SELECT 1 FROM identity_mfa.factor_references WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND method='security-key')
AND EXISTS(SELECT 1 FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2 AND version=$9::numeric AND active_factors=$7-1)
AND EXISTS(SELECT 1 FROM identity_mfa.security_key_factor_update_effects e WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.command_id=$4 AND e.purpose=$5 AND e.factor_id=$3
 AND e.before_authority=$6::numeric AND e.active_before=$7 AND e.proof_id=$8 AND (e.recovery_identity IS NOT NULL)=$10)`

// RecoverParticipant reconciles an original removal from its retained
// effect row, joined to the proof it consumed, and the session owner's
// effect evidence; an absent effect with no session effect proves the
// command never committed.
func (p *securityKeyFactorUpdatePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.state == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	b, f, l, err := w.FeatureScope(p)
	if err != nil || f.Operation != securityKeyFactorUpdateOperation() || f.Contributor != p.Descriptor() || l.EventType != "factor.removed.v1" || l.BeforeVersion == 0 || l.BeforeVersion == math.MaxUint64 || l.AfterVersion != l.BeforeVersion+1 || b.RecordID != string(b.UserID) {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	status, err := p.state.config.Sessions.Recover(ctx, w, p)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	rows, err := w.Query(ctx, `SELECT e.before_authority::text,e.after_authority::text,v.used_purpose FROM identity_mfa.security_key_factor_update_effects e JOIN identity_mfa.security_key_factor_verifications v ON v.tenant_id=e.tenant_id AND v.user_id=e.user_id AND v.proof_id=e.proof_id AND v.used_command_id=e.command_id AND v.target_factor_id=e.factor_id WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.command_id=$3 AND e.purpose=$4`, string(b.TenantID), string(b.UserID), id, b.OperationID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, rows.Err()
		}
		if status == kernel.RecoveryNotCommitted {
			return status, nil
		}
		return kernel.RecoveryUnknown, nil
	}
	var before, after, purpose string
	if rows.Scan(&before, &after, &purpose) != nil || rows.Next() || rows.Err() != nil || status != kernel.RecoveryCommitted ||
		before != strconv.FormatUint(l.BeforeVersion, 10) || after != strconv.FormatUint(l.AfterVersion, 10) || purpose != b.OperationID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}

func (p *securityKeyFactorUpdatePhase) destroy() {
	clear(p.record.Original.Signature)
}

// Format redacts the removal target's credential identity.
func (securityKeyRemovalTarget) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.securityKeyRemovalTarget(redacted)"))
}

// LogValue emits only a fixed redaction marker.
func (securityKeyRemovalTarget) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyRemovalTarget(redacted)")
}

// MarshalJSON rejects implicit credential identity export.
func (securityKeyRemovalTarget) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit credential identity export.
func (securityKeyRemovalTarget) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// Format redacts the invocation's session, proof and credential custody.
func (securityKeyFactorUpdatePhase) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.securityKeyFactorUpdatePhase(redacted)"))
}

// LogValue emits only a fixed redaction marker.
func (securityKeyFactorUpdatePhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyFactorUpdatePhase(redacted)")
}

// MarshalJSON rejects implicit invocation custody export.
func (securityKeyFactorUpdatePhase) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit invocation custody export.
func (securityKeyFactorUpdatePhase) MarshalText() ([]byte, error) { return nil, invalidAuthority() }
