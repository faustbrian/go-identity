package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

// securityKeyStepUpFactor is the account's one confirmed security key as
// read before a step-up command: its factor, credential, protocol scope, the
// confirmed row version, the credential's current version and the account
// factor generation. Protected Work fences every part again.
type securityKeyStepUpFactor struct {
	FactorID          string
	CredentialID      []byte
	RPID              string
	UserHandle        []byte
	EnrollmentVersion uint64
	CredentialVersion uint64
	AuthorityVersion  uint64
}

// securityKeyStepUpPhase is one options or verify invocation's registered
// participant.
type securityKeyStepUpPhase struct {
	state        *securityKeyStepUpState
	verify       bool
	user         identity.UserID
	tenant       identity.TenantID
	action       auth.Purpose
	organization string
	// target is the one factor a factor-management proof may change; an
	// owner action proof has none.
	target       string
	network      string
	primary      SecurityKeyStepUpPrimary
	factor       securityKeyStepUpFactor
	scope        webauthnpg.SecurityKeyStepUpScope
	until        time.Time
	coordinator  *kernel.Coordinator
	contributors []kernel.ContributorDescriptor
	creation     *webauthnpg.SecurityKeyCreation
	finalization *webauthnpg.SecurityKeyFinalization
	mutation     webauthn.AssertionMutation
	binding      identity.CommandBinding
	command      identity.Command
	counters     kernel.CommandCounterPlan
	risk         *risk.ProtectedProviderAdmission
	createdAt    time.Time
	result       identity.CommandResult
	record       factorVerificationRecord
	applied      bool
	// runErr is the kernel's own error for this command; the protocol owner
	// redacts callback errors, so the service returns this one instead.
	runErr error
}

func (*securityKeyStepUpPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func (p *securityKeyStepUpPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyStepUpOperation(p.verify)}
}

// load binds the authenticated current session and the account's confirmed
// security key, and derives the step-up scope the ceremony is bound to.
func (p *securityKeyStepUpPhase) load(ctx context.Context) error {
	original, err := p.primary.Original()
	if err != nil {
		return err
	}
	b, err := original.Bindings()
	if err != nil || b.TenantID != p.tenant || b.UserID != p.user || b.SessionID == "" || b.Version == 0 {
		return identity.ForbiddenError{}
	}
	if p.until, err = p.primary.Deadline(); err != nil {
		return err
	}
	now, err := securityKeyDatabaseTime(ctx, p.state.pool)
	if err != nil {
		return err
	}
	if !now.Before(p.until) {
		return identity.ForbiddenError{}
	}
	if p.factor, err = readSecurityKeyStepUpFactor(ctx, p.state.pool, p.tenant, p.user); err != nil {
		return err
	}
	if p.factor.RPID != p.state.config.Protocol.RelyingParty.ID {
		return identity.ForbiddenError{}
	}
	p.scope = webauthnpg.SecurityKeyStepUpScope{SessionID: b.SessionID, SessionVersion: b.Version, Purpose: string(p.action), RecordID: p.recordID()}
	p.createdAt = now
	return nil
}

// readSecurityKeyStepUpFactor reads the account's one confirmed security
// key, its enrollment protocol scope, the credential's current version and
// the current factor generation for an active user. A missing, ambiguous or
// foreign key denies; at most two rows are read so ambiguity is refused.
func readSecurityKeyStepUpFactor(ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID) (securityKeyStepUpFactor, error) {
	rows, err := pool.Raw().Query(ctx, securityKeyStepUpFactorSQL, string(tenant), string(user))
	if err != nil {
		return securityKeyStepUpFactor{}, securityKeyReadError(ctx)
	}
	defer rows.Close()
	var out securityKeyStepUpFactor
	var enrollment, credential, authority string
	found := 0
	for rows.Next() {
		found++
		if found > 1 || rows.Scan(&out.FactorID, &out.CredentialID, &out.RPID, &out.UserHandle, &enrollment, &credential, &authority) != nil {
			return securityKeyStepUpFactor{}, identity.ForbiddenError{}
		}
	}
	if err := rows.Err(); err != nil {
		return securityKeyStepUpFactor{}, securityKeyReadError(ctx)
	}
	if _, err := identity.ParseCommandID(out.FactorID); found != 1 || err != nil || len(out.CredentialID) == 0 || len(out.CredentialID) > 1023 || out.RPID == "" || len(out.UserHandle) != 32 {
		return securityKeyStepUpFactor{}, identity.ForbiddenError{}
	}
	for _, v := range []struct {
		text string
		dest *uint64
	}{{enrollment, &out.EnrollmentVersion}, {credential, &out.CredentialVersion}, {authority, &out.AuthorityVersion}} {
		n, err := strconv.ParseUint(v.text, 10, 64)
		if err != nil || n == 0 || n == ^uint64(0) {
			return securityKeyStepUpFactor{}, identity.ForbiddenError{}
		}
		*v.dest = n
	}
	out.CredentialID, out.UserHandle = bytes.Clone(out.CredentialID), bytes.Clone(out.UserHandle)
	return out, identity.CallerCause(ctx)
}

const securityKeyStepUpFactorSQL = `SELECT f.factor_id,f.credential_id,e.rp_id,e.user_handle,f.row_version::text,w.version::text,a.version::text
FROM identity_mfa.security_key_factors f
JOIN identity_mfa.security_key_enrollments e ON e.tenant_id=f.tenant_id AND e.user_id=f.user_id AND e.factor_id=f.factor_id
JOIN webauthn.credentials w ON w.tenant_id=f.tenant_id AND w.user_id=f.user_id AND w.credential_id=f.credential_id AND w.rp_id=e.rp_id AND COALESCE(w.record->>'PublicKey','')<>''
JOIN identity_mfa.factor_authorities a ON a.tenant_id=f.tenant_id AND a.user_id=f.user_id
JOIN identity.users u ON u.tenant_id=f.tenant_id AND u.user_id=f.user_id
WHERE f.tenant_id=$1 AND f.user_id=$2 AND u.status='active' AND a.active_factors BETWEEN 1 AND 64
ORDER BY f.factor_id LIMIT 2`

// fence locks, in the command's Work, the active user, the unchanged
// account factor generation and the confirmed factor whose credential the
// ceremony names, with that credential's own security-key registration
// provenance. A disabled, replaced or foreign key, or a generation bump since
// the request was read, denies.
func (p *securityKeyStepUpPhase) fence(ctx context.Context, w kernel.Work) error {
	b := p.binding
	if err := requireSecurityKeySessionFactor(ctx, w, b, p.user, p.factor.FactorID, SecurityKeySessionFactorState{EnrollmentVersion: p.factor.EnrollmentVersion, AuthorityVersion: p.factor.AuthorityVersion}); err != nil {
		return err
	}
	var locked, enrollment string
	err := completionTOTPStore(w).query(ctx, securityKeyCompletionFactorSQL, []any{string(b.TenantID), string(p.user), p.factor.FactorID, p.factor.CredentialID, base64.StdEncoding.EncodeToString(p.factor.CredentialID)}, &locked, &enrollment)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if locked != p.factor.FactorID || enrollment != strconv.FormatUint(p.factor.EnrollmentVersion, 10) {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.until) {
		return identity.ForbiddenError{}
	}
	return checkSecurityKeyRisk(ctx, w, p.risk)
}

// stepUpFields are the command's own step-up bindings beyond the protocol
// participant's: the action, the organization, the factor and its fences.
func (p *securityKeyStepUpPhase) stepUpFields(fields []identity.FeatureField) []identity.FeatureField {
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	fields = append(fields, text("factor.action", string(p.action)), text("factor.organization", p.organization), text("factor.id", p.factor.FactorID),
		number("factor.enrollment", p.factor.EnrollmentVersion), number("factor.authority", p.factor.AuthorityVersion))
	if p.target != "" {
		fields = append(fields, text("factor.target", p.target))
	}
	return fields
}

// recordID is the one record the step-up binds: the target factor for factor
// management, the organization for an owner action.
func (p *securityKeyStepUpPhase) recordID() string {
	if p.target != "" {
		return p.target
	}
	return p.organization
}

// prepare builds the session-bound command and admits its counters and
// protected risk exactly once before its reservation.
func (p *securityKeyStepUpPhase) prepare(ctx context.Context, b identity.CommandBinding, fields []identity.FeatureField) error {
	command, err := p.primary.Command(b, p.stepUpFields(fields))
	if err != nil {
		return err
	}
	command, counters, err := p.state.counters.PrepareCommandCounters(command, risk.Subject{User: string(b.UserID), Session: p.scope.SessionID, Network: p.network}, p.createdAt)
	if err != nil {
		return err
	}
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID)}
	assessment, err := p.state.config.Risk.Evaluation.EvaluateProtectedProviders(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing})
	if err != nil {
		return enrollmentReadError(ctx)
	}
	admission, err := p.state.custody.Prepare(ctx, assessment, scope)
	if err != nil {
		return err
	}
	now, err := securityKeyDatabaseTime(ctx, p.state.pool)
	if err != nil {
		return err
	}
	if err := admission.CheckAt(ctx, now); err != nil {
		return err
	}
	p.binding, p.command, p.counters, p.risk = b, command, counters, &admission
	return nil
}

func (p *securityKeyStepUpPhase) commandBinding(id identity.CommandID) identity.CommandBinding {
	op := securityKeyStepUpOperation(p.verify)
	b := identity.CommandBinding{CommandID: id, TenantID: p.tenant, UserID: p.user, ActorID: identity.ActorID(p.user), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.state.config.PolicyID, PolicyVersion: p.state.config.PolicyVersion, CorrelationID: string(id)}
	if p.verify {
		b.RecordID = p.factor.FactorID
	}
	return b
}

// create runs the WebAuthn creation callback for the options command: the
// ceremony is stored under the step-up scope in the command's one Work.
// Issuing a challenge moves no record, so the lifecycle declares no version
// and the audit subject is the user.
func (p *securityKeyStepUpPhase) create(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	bad := func(err error) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	if p.creation != nil || p.primary == nil {
		return bad(invalidAuthority())
	}
	intent, err := input.Intent()
	if err != nil {
		return bad(err)
	}
	creation, err := p.state.config.Store.SecurityKeyStepUpAssertionCreation(input, p.scope)
	if err != nil {
		return bad(err)
	}
	defer creation.Discard()
	p.creation = creation
	fields, err := creation.Fields()
	if err != nil {
		return bad(err)
	}
	b := p.commandBinding(intent.Context.CommandID)
	if err := p.prepare(ctx, b, fields); err != nil {
		p.runErr = err
		return bad(err)
	}
	life := kernel.LifecyclePlan{EventType: "mfa.security-key.step-up-challenge-created.v1"}
	subject := securityKeyFeatureSubject{kind: "user", id: string(p.user), actor: audit.ActorHuman}
	result, runErr := runSecurityKeyFeatureFor(ctx, p.coordinator, p.contributors, p, b, p.command, securityKeyStepUpOperation(false), life, &p.counters, p.createdAt, subject, func(ctx context.Context) error {
		now, err := securityKeyDatabaseTime(ctx, p.state.pool)
		if err != nil {
			return err
		}
		return creation.Generate(ctx, now)
	})
	p.result, p.runErr = result, runErr
	if runErr != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, runErr
	}
	record, challenge, err := creation.Result(result)
	return record, challenge, result.Outcome, err
}

// finalize runs the WebAuthn finalization callback for the verify command.
// The assertion must name the confirmed key the request read. The lifecycle
// declares the credential's own version move, which the protocol
// participant binds to the assertion; the audit aggregate is that
// credential, named by the factor that owns exactly one.
func (p *securityKeyStepUpPhase) finalize(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	bad := func(err error) (webauthn.Credential, identity.CommitOutcome, error) {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	if p.finalization != nil || p.primary == nil {
		return bad(invalidAuthority())
	}
	m, err := input.Mutation()
	if err != nil || !bytes.Equal(m.Before.ID, p.factor.CredentialID) || !bytes.Equal(m.After.ID, p.factor.CredentialID) || m.Before.UserID != p.user || m.Before.Version != p.factor.CredentialVersion {
		return bad(identity.ForbiddenError{})
	}
	finalization, err := p.state.config.Store.SecurityKeyStepUpAssertionFinalization(input, p.scope)
	if err != nil {
		return bad(identity.ForbiddenError{})
	}
	p.finalization, p.mutation = finalization, m
	fields, err := finalization.Fields()
	if err != nil {
		return bad(err)
	}
	b := p.commandBinding(m.Context.CommandID)
	if err := p.prepare(ctx, b, fields); err != nil {
		p.runErr = err
		return bad(err)
	}
	life := kernel.LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: m.Before.Version, AfterVersion: m.After.Version}
	subject := securityKeyFeatureSubject{kind: "security_key_credential", id: p.factor.FactorID, actor: audit.ActorHuman}
	result, runErr := runSecurityKeyFeatureFor(ctx, p.coordinator, p.contributors, p, b, p.command, securityKeyStepUpOperation(true), life, &p.counters, p.createdAt, subject, nil)
	p.result, p.runErr = result, runErr
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	credential, err := finalization.Result(result)
	return credential, result.Outcome, err
}

func (p *securityKeyStepUpPhase) participantFor() (interface {
	Validate(identity.Command, kernel.CommandPlan) error
	Apply(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
	Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
}, error) {
	if p.verify {
		if p.finalization == nil {
			return nil, invalidAuthority()
		}
		return p.finalization, nil
	}
	if p.creation == nil {
		return nil, invalidAuthority()
	}
	return p.creation, nil
}

func (p *securityKeyStepUpPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	participant, err := p.participantFor()
	if err != nil || c != p.command {
		return invalidAuthority()
	}
	return participant.Validate(c, plan)
}

// ApplyFeature fences the session, the key and its generation, applies the
// protocol participant and, for verify, stores the signed one-use proof, all
// in the command's one Work.
func (p *securityKeyStepUpPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	participant, err := p.participantFor()
	if err != nil || c != p.command {
		return identity.FeatureReceipt{}, invalidAuthority()
	}
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.fence(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := participant.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if !p.verify {
		return identity.FeatureReceipt{Operation: securityKeyStepUpOperation(false)}, nil
	}
	if err := p.persistProof(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: securityKeyStepUpOperation(true), BeforeVersion: p.mutation.Before.Version, AfterVersion: p.mutation.After.Version}, nil
}

func (p *securityKeyStepUpPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	participant, err := p.participantFor()
	if err != nil || c != p.command {
		return invalidAuthority()
	}
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return err
	}
	if err := p.fence(ctx, w); err != nil {
		return err
	}
	return participant.Check(ctx, w, p, c)
}

// persistProof signs and stores the one-use proof: the action, the acting
// user, the session and its version, bounded by TTL and the original
// session's lifetime, bound to the organization and the confirmed factor's
// generation.
func (p *securityKeyStepUpPhase) persistProof(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	original, err := p.primary.Original()
	if err != nil {
		return err
	}
	life, err := original.LifetimeAcross(now)
	if err != nil {
		return identity.ForbiddenError{}
	}
	expires := now.Add(p.state.config.TTL)
	if life.ExpiresAt.Before(expires) {
		expires = life.ExpiresAt
	}
	b, c := p.binding, p.state.config
	proof := auth.ReauthenticationProof{Proof: auth.Proof{ID: auth.ProofID(b.CommandID), Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "security-key", Assurance: auth.AssuranceMultiFactor, Purpose: p.action, Audience: c.Audience, IssuedAt: now, ExpiresAt: expires},
		SessionID: p.scope.SessionID, SessionVersion: p.scope.SessionVersion, Action: string(p.action)}
	signed, err := c.SigningKey.sign(auth.SignedReauthenticationRecord{Issuer: c.Issuer, Environment: c.Environment, Proof: proof, ProofVersion: 1, CredentialID: p.factor.FactorID, CredentialVersion: p.factor.EnrollmentVersion})
	if err != nil {
		return err
	}
	p.record = factorVerificationRecord{Schema: 4, Original: signed, FactorAuthorityVersion: p.factor.AuthorityVersion, OrganizationID: p.organization, TargetFactorID: p.target}
	wire, err := encodeSecurityKeyFactorVerificationRecord(p.record)
	if err != nil {
		return err
	}
	defer clear(wire)
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return invalidAuthority()
	}
	// An owner action proof keeps the v54 statement; only a factor-management
	// proof names the v55 target column.
	statement := `INSERT INTO identity_mfa.security_key_factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,organization_id,command_id,purpose,record) VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,$7,$8,$9,$10)`
	record := p.organization
	if p.target != "" {
		statement, record = `INSERT INTO identity_mfa.security_key_factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,target_factor_id,command_id,purpose,record) VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,$7,$8,$9,$10)`, p.target
	}
	n, err := w.Exec(ctx, statement,
		string(b.CommandID), string(b.TenantID), string(b.UserID), p.factor.FactorID, strconv.FormatUint(p.factor.EnrollmentVersion, 10), strconv.FormatUint(p.factor.AuthorityVersion, 10), record, id, b.OperationID, wire)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// RecoverParticipant reconciles an original command. Options reconciles
// through the protocol owner: absent protocol effects prove it never
// committed. Verify also requires its own signed proof row.
func (p *securityKeyStepUpPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.state == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if !p.verify {
		return p.state.config.Store.RecoverSecurityKey(ctx, w, p)
	}
	b, f, _, err := w.FeatureScope(p)
	if err != nil || f.Operation != securityKeyStepUpOperation(true) {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	rows, err := w.Query(ctx, `SELECT record FROM identity_mfa.security_key_factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND factor_id=$4 AND octet_length(record) BETWEEN 1 AND 32768`, string(b.TenantID), string(b.UserID), string(b.CommandID), b.RecordID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, rows.Err()
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var wire []byte
	if rows.Scan(&wire) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	defer clear(wire)
	r, err := decodeSecurityKeyFactorVerificationRecord(auth.ProofID(b.CommandID), string(b.TenantID), string(b.UserID), wire)
	if err != nil || r.Original.CredentialID != b.RecordID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	frame, err := r.Original.SigningBytes()
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer clear(frame)
	key := p.state.config.VerificationKeys[r.Original.KeyID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, frame, r.Original.Signature) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}

func (p *securityKeyStepUpPhase) destroy() {
	clear(p.record.Original.Signature)
}
