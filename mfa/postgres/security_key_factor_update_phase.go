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
	// disable selects the MFA disable parent over the key instead of factor
	// management; remaining holds its committed pending inventory.
	disable   *mfa.DisableRequest
	remaining []mfa.FactorProjection
}

// operation is the invocation's native operation: factor-management removal
// or MFA disable.
func (p *securityKeyFactorUpdatePhase) operation() identity.FeatureOperation {
	if p.disable != nil {
		return securityKeyDisableOperation()
	}
	return securityKeyFactorUpdateOperation()
}

func (*securityKeyFactorUpdatePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func (p *securityKeyFactorUpdatePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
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
	state := p.state
	step := state.stepup.config
	op := p.operation()
	original, err := p.primary.Original()
	if err != nil {
		return err
	}
	s, err := original.Bindings()
	if err != nil || s.TenantID != p.request.TenantID || s.UserID != p.user || s.SessionID == "" || s.Version == 0 {
		return identity.ForbiddenError{}
	}
	if p.until, err = p.primary.Deadline(); err != nil {
		return err
	}
	// All-target disable resolves the account's one confirmed key; the proof
	// must name that key.
	if p.disable != nil && p.disable.Target == mfa.AllFactors {
		if p.request.FactorID, err = readSecurityKeyDisableTarget(ctx, state, p.request.TenantID, p.user); err != nil {
			return err
		}
	}
	r := p.request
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
	// The proof must be this session's, for this operation, naming exactly
	// the key being removed and no organization. The key that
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
	// Disable carries no expected version: it removes the key as it is now.
	if p.disable == nil && p.target.Version != r.ExpectedVersion {
		return identity.ConflictError{}
	}
	if p.disable != nil {
		// Disable removes only the account's sole active factor, and no other
		// live factor method or recovery set may remain beside it.
		if !p.last() {
			return identity.ForbiddenError{}
		}
		if err := readSecurityKeyDisableInventory(ctx, state, r.TenantID, p.user, p.disable.Target == mfa.AllFactors); err != nil {
			return err
		}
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
	if p.disable != nil {
		fields = append(fields, number("disable.target", uint64(p.disable.Target)))
	}
	return fields, nil
}

// run builds the session-bound command, admits its counters and protected
// risk once, and executes it in one Work.
func (p *securityKeyFactorUpdatePhase) run(ctx context.Context, id identity.CommandID) (identity.CommandResult, error) {
	step := p.state.stepup.config
	op := p.operation()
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
	request := webauthnpg.SecurityKeySelfRemovalRequest{
		Context: webauthn.CeremonyContext{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, CorrelationID: b.CorrelationID},
		RPID:    p.target.RPID, CredentialID: p.target.CredentialID,
	}
	removal, err := step.Store.SecurityKeySelfRemoval(request)
	if p.disable != nil {
		removal, err = step.Store.SecurityKeySelfDisable(request)
	}
	if err != nil {
		return identity.CommandResult{}, invalidAuthority()
	}
	p.binding, p.command, p.counters, p.risk, p.removal = b, command, counters, &admission, removal
	subject := securityKeyFeatureSubject{kind: "user", id: string(b.UserID), actor: audit.ActorHuman}
	return runSecurityKeyFeatureFor(ctx, p.coordinator, p.contributors, p, b, command, op, p.lifecycle(), &p.counters, p.createdAt, subject, nil)
}

func (p *securityKeyFactorUpdatePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.removal == nil || c != p.command || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}) ||
		plan.SubjectType != "user" || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || plan.CommandCounters == nil || *plan.CommandCounters != p.counters ||
		plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil || plan.RiskEvidence != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil || len(plan.Audits) != 1 {
		return invalidAuthority()
	}
	if a := plan.Audits[0]; !a.Required || a.EventType != p.operation().OperationID || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" {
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
	if p.disable != nil {
		if !p.last() {
			return zero, identity.ForbiddenError{}
		}
		if err := requireSecurityKeyDisableInventory(ctx, w, tenant, user, p.disable.Target == mfa.AllFactors); err != nil {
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
	if p.disable != nil && p.disable.Target == mfa.AllFactors {
		// All-target disable also erases unconfirmed enrollments; their
		// factor references remain.
		if _, err := w.Exec(ctx, securityKeyDisablePendingSQL, tenant, user); err != nil {
			return zero, err
		}
		if err := retireSecurityKeyDisablePending(ctx, w, tenant, user); err != nil {
			return zero, err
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
	// A removal keeps the v57 statement; only a disable names the v58 column.
	if p.disable != nil {
		n, err = w.Exec(ctx, `INSERT INTO identity_mfa.security_key_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_authority,after_authority,active_before,active_after,proof_id,recovery_identity,disable_target) VALUES($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8,$9,$10,$11,$12)`,
			tenant, user, id, b.OperationID, factor, strconv.FormatUint(l.BeforeVersion, 10), strconv.FormatUint(l.AfterVersion, 10), int16(t.Active), int16(t.Active-1), proofID, recovery, int16(p.disable.Target))
	} else {
		n, err = w.Exec(ctx, `INSERT INTO identity_mfa.security_key_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_authority,after_authority,active_before,active_after,proof_id,recovery_identity) VALUES($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8,$9,$10,$11)`,
			tenant, user, id, b.OperationID, factor, strconv.FormatUint(l.BeforeVersion, 10), strconv.FormatUint(l.AfterVersion, 10), int16(t.Active), int16(t.Active-1), proofID, recovery)
	}
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return zero, err
	}
	if p.disable != nil {
		if err := p.readDisableRemaining(ctx, w); err != nil {
			return zero, err
		}
	}
	p.result = mfa.FactorProjection{ID: p.request.FactorID, Method: "security-key", State: mfa.FactorRevoked, CreatedAt: t.CreatedAt, Version: t.Version + 1}
	p.applied = true
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: l.BeforeVersion, AfterVersion: l.AfterVersion}, nil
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
	if p.disable != nil {
		// Disable leaves no other live method or recovery set, all-target no
		// pending enrollment, and its effect names its target.
		// After all-target retirement no pending row may remain either.
		if err := requireSecurityKeyDisableInventory(ctx, w, string(b.TenantID), string(b.UserID), false); err != nil {
			return err
		}
		var done bool
		if err := completionTOTPStore(w).query(ctx, securityKeyDisableFinalSQL, []any{string(b.TenantID), string(b.UserID), id, int16(p.disable.Target)}, &done); err != nil {
			return attemptStoreError(ctx, err)
		}
		if !done {
			return identity.ForbiddenError{}
		}
	}
	return p.checkFresh(ctx, w)
}

const securityKeyDisableFinalSQL = `SELECT EXISTS(SELECT 1 FROM identity_mfa.security_key_factor_update_effects WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3 AND purpose='identity.mfa.disable' AND disable_target=$4)
 AND ($4<>2 OR NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_enrollments e WHERE e.tenant_id=$1 AND e.user_id=$2 AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id)))`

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
	if err != nil || f.Operation != p.operation() || f.Contributor != p.Descriptor() || l.EventType != "factor.removed.v1" || l.BeforeVersion == 0 || l.BeforeVersion == math.MaxUint64 || l.AfterVersion != l.BeforeVersion+1 || b.RecordID != string(b.UserID) {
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

func securityKeyDisableOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.disable", SchemaID: "mfa-security-key-disable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// readSecurityKeyDisableTarget reads the account's one confirmed key, which
// all-target disable removes. None or several deny.
func readSecurityKeyDisableTarget(ctx context.Context, state *securityKeyFactorUpdateState, tenant identity.TenantID, user identity.UserID) (mfa.FactorID, error) {
	rows, err := state.stepup.pool.Raw().Query(ctx, `SELECT factor_id FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id LIMIT 2`, string(tenant), string(user))
	if err != nil {
		return "", securityKeyReadError(ctx)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			return "", identity.UnavailableError{}
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return "", securityKeyReadError(ctx)
	}
	if len(ids) != 1 {
		return "", identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(ids[0]); err != nil {
		return "", identity.ForbiddenError{}
	}
	return mfa.FactorID(ids[0]), nil
}

// securityKeyDisableLiveSQL builds the predicate that no TOTP or OTP factor
// beside the key is live, and no recovery set of a live factor: a confirmed
// factor (state 2) is always live; a pending one (state 1) is live only while
// its enrollment is unexpired at $3, and all-target disable ($4) retires
// pending rows instead of counting them. Expired abandoned enrollments never
// block disable. otp names whether OTP factor storage is installed.
func securityKeyDisableLiveSQL(otp bool) string {
	live := func(table, alias string) string {
		return `SELECT 1 FROM identity_mfa.` + table + ` ` + alias + ` WHERE ` + alias + `.tenant_id=$1 AND ` + alias + `.user_id=$2 AND (` + alias + `.state=2 OR NOT $4::boolean AND ` + alias + `.state=1 AND ` + alias + `.enrollment_expires_at>$3)`
	}
	sql := `SELECT NOT EXISTS(` + live("totp_factors", "t") + `)
 AND NOT EXISTS(SELECT 1 FROM identity_mfa.recovery_sets s WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.state<>3 AND EXISTS(` + live("totp_factors", "t") + ` AND t.factor_id=s.factor_id))`
	if otp {
		sql += `
 AND NOT EXISTS(` + live("otp_factors", "o") + `)
 AND NOT EXISTS(SELECT 1 FROM identity_mfa.recovery_sets s WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.state<>3 AND EXISTS(` + live("otp_factors", "o") + ` AND o.factor_id=s.factor_id))`
	}
	return sql
}

const securityKeyDisableOTPStorageSQL = `SELECT pg_catalog.to_regclass('identity_mfa.otp_factors') IS NOT NULL`

// readSecurityKeyDisableInventory refuses disable before any write when
// another factor method or its recovery set is live.
func readSecurityKeyDisableInventory(ctx context.Context, state *securityKeyFactorUpdateState, tenant identity.TenantID, user identity.UserID, all bool) error {
	var otp bool
	if err := state.stepup.pool.Raw().QueryRow(ctx, securityKeyDisableOTPStorageSQL).Scan(&otp); err != nil {
		return securityKeyReadError(ctx)
	}
	var alone bool
	if err := state.stepup.pool.Raw().QueryRow(ctx, securityKeyDisableLiveSQL(otp), string(tenant), string(user), time.Now().UTC(), all).Scan(&alone); err != nil {
		return securityKeyReadError(ctx)
	}
	if !alone {
		return identity.ForbiddenError{}
	}
	return nil
}

// requireSecurityKeyDisableInventory repeats the inventory check in the
// disabling Work at its database time.
func requireSecurityKeyDisableInventory(ctx context.Context, w kernel.Work, tenant, user string, all bool) error {
	var otp bool
	if err := completionTOTPStore(w).query(ctx, securityKeyDisableOTPStorageSQL, nil, &otp); err != nil {
		return attemptStoreError(ctx, err)
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	var alone bool
	if err := completionTOTPStore(w).query(ctx, securityKeyDisableLiveSQL(otp), []any{tenant, user, now, all}, &alone); err != nil {
		return attemptStoreError(ctx, err)
	}
	if !alone {
		return identity.ForbiddenError{}
	}
	return nil
}

// retireSecurityKeyDisablePending retires, for all-target disable, every
// pending TOTP and OTP enrollment beside the key with its recovery set, as
// TOTP disable retires its own pending siblings. At most 64 are retired in
// one Work; more conflict rather than partially retiring the set.
func retireSecurityKeyDisablePending(ctx context.Context, w kernel.Work, tenant, user string) error {
	var otp bool
	if err := completionTOTPStore(w).query(ctx, securityKeyDisableOTPStorageSQL, nil, &otp); err != nil {
		return attemptStoreError(ctx, err)
	}
	tables := []struct{ table, erasure string }{{"totp_factors", "encrypted_secret=NULL,last_step=NULL"}}
	if otp {
		tables = append(tables, struct{ table, erasure string }{"otp_factors", "identifier_id=NULL,identifier_version=NULL,verification_version=NULL"})
	}
	for _, t := range tables {
		// The management label is optional storage; clear it where installed.
		var labeled bool
		if err := completionTOTPStore(w).query(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('identity_mfa.`+t.table+`') AND attname='label' AND NOT attisdropped)`, nil, &labeled); err != nil {
			return attemptStoreError(ctx, err)
		}
		erasure := t.erasure
		if labeled {
			erasure = "label=''," + erasure
		}
		rows, err := w.Query(ctx, `SELECT factor_id,row_version::text FROM identity_mfa.`+t.table+` WHERE tenant_id=$1 AND user_id=$2 AND state=1 ORDER BY factor_id LIMIT 64 FOR UPDATE`, tenant, user)
		if err != nil {
			return err
		}
		type pending struct{ id, version string }
		var selected []pending
		for rows.Next() {
			var item pending
			if rows.Scan(&item.id, &item.version) != nil {
				rows.Close()
				return identity.UnavailableError{}
			}
			selected = append(selected, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(selected) == 64 {
			return identity.ConflictError{}
		}
		for _, item := range selected {
			n, err := w.Exec(ctx, `UPDATE identity_mfa.`+t.table+` SET state=3,`+erasure+`,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=1 AND row_version=$4::numeric`, tenant, user, item.id, item.version)
			if err != nil {
				return err
			}
			if n != 1 {
				return identity.ConflictError{}
			}
			if _, err := w.Exec(ctx, `UPDATE identity_mfa.recovery_sets SET state=3,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state<>3`, tenant, user, item.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// readDisableRemaining captures the committed pending inventory in the
// disabling Work: unconfirmed, unexpired security-key enrollments, which
// all-target disable has erased.
func (p *securityKeyFactorUpdatePhase) readDisableRemaining(ctx context.Context, w kernel.Work) error {
	b := p.binding
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, `SELECT e.factor_id,e.created_at FROM identity_mfa.security_key_enrollments e WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.expires_at>$3 AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id) ORDER BY e.factor_id LIMIT 101`, string(b.TenantID), string(b.UserID), now)
	if err != nil {
		return err
	}
	defer rows.Close()
	factors := make([]mfa.FactorProjection, 0, 4)
	for rows.Next() {
		var id string
		var created time.Time
		if rows.Scan(&id, &created) != nil || len(factors) == 100 {
			return identity.UnavailableError{}
		}
		factors = append(factors, mfa.FactorProjection{ID: mfa.FactorID(id), Method: "security-key", State: mfa.FactorPending, CreatedAt: created.UTC(), Version: 1})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if p.disable.Target == mfa.AllFactors && len(factors) != 0 || (mfa.ListResult{Factors: factors}).ValidateAt(now) != nil {
		return identity.UnavailableError{}
	}
	p.remaining = factors
	return nil
}
