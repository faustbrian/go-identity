package mfapostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type trustedDeviceRevokeInput struct {
	Binding          identity.CommandBinding
	DeviceID         mfa.TrustedDeviceID
	Primary          []byte
	Record           factorVerificationRecord
	Intent           [32]byte
	BeforeVersion    uint64
	CreatedAt, Until time.Time
}

type trustedDeviceRevokeOutput struct {
	Schema     uint32
	Generation uint64
	Input      trustedDeviceRevokeInput
	Risk       enrollmentStoredRisk
}

type trustedDeviceRevokePhase struct {
	state       *trustedDeviceRevokeState
	request     mfa.TrustedDeviceRevokeRequest
	input       *trustedDeviceRevokeInput
	primary     TOTPActivePrimary
	command     identity.Command
	plan        kernel.CommandPlan
	counters    kernel.CommandCounterPlan
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
	output      *trustedDeviceRevokeOutput
	risk        risk.ProtectedProviderAdmission
	effect      *trustedDeviceRevokeEffect
}

const trustedDeviceRevokedEvent = "trusted_device.revoked.v1"

func (*trustedDeviceRevokePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func (*trustedDeviceRevokePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{trustedDeviceRevokeOperation()}
}

func (p *trustedDeviceRevokePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: trustedDeviceRevokedEvent, BeforeVersion: p.input.BeforeVersion, AfterVersion: p.input.BeforeVersion + 1}
}

func (p *trustedDeviceRevokePhase) query() identity.RecoveryQuery {
	r := p.request
	return identity.RecoveryQuery{CommandID: r.CommandID, TenantID: r.TenantID, UserID: identity.UserID(r.Caller.Request.Subject.ID), ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: authorization.SubjectUser, OperationID: trustedDeviceRevokeOperation().OperationID, RecordID: string(r.Caller.Request.Subject.ID)}
}

func (p *trustedDeviceRevokePhase) aad(generation uint64) (envelope.Context, error) {
	if p == nil || p.state == nil || generation == 0 {
		return envelope.Context{}, invalidAuthority()
	}
	r := p.request
	frame, err := json.Marshal(struct {
		Profile, Tenant, User, Command string
		Configuration                  [32]byte
		Generation                     uint64
	}{"mfa-trusted-device-revoke-v1", string(r.TenantID), string(r.Caller.Request.Subject.ID), string(r.CommandID), p.state.identity, generation})
	if err != nil {
		return envelope.Context{}, invalidAuthority()
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "mfa-trusted-device-revoke-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *trustedDeviceRevokePhase) deadline(primary TOTPActivePrimary, record factorVerificationRecord) (time.Time, error) {
	until, err := primary.Deadline()
	if err != nil {
		return time.Time{}, err
	}
	original, err := primary.Original()
	if err != nil {
		return time.Time{}, err
	}
	s, err := original.Bindings()
	if err != nil {
		return time.Time{}, err
	}
	for _, candidate := range []time.Time{record.Original.Proof.Proof.ExpiresAt, record.Original.Proof.Proof.IssuedAt.Add(p.state.config.MaximumAge), s.Authentication.Proof.IssuedAt.Add(p.state.config.MaximumAge)} {
		if candidate.Before(until) {
			until = candidate
		}
	}
	return until, nil
}

func (p *trustedDeviceRevokePhase) load(ctx context.Context) error {
	id, _ := base64.RawURLEncoding.DecodeString(string(p.request.CommandID))
	var exists bool
	if err := p.state.shared.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1)`, id).Scan(&exists); err != nil {
		return enrollmentReadError(ctx)
	}
	if exists {
		wire, generation, err := p.coordinator.QueryFeaturePreparation(ctx, p.query(), p.request.Caller, kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: trustedDeviceRevokeOperation()}, p)
		if err != nil {
			return err
		}
		defer clear(wire)
		return p.restoreOutput(ctx, generation, wire)
	}
	primary, observed, err := p.state.config.Primary.PrepareTrustedDeviceRevoke(ctx, p.request)
	if err != nil {
		return err
	}
	original, err := primary.Original()
	if err != nil {
		return err
	}
	s, err := original.Bindings()
	if err != nil || observed.ValidateAt(time.Now()) != nil || s.TenantID != p.request.TenantID || s.UserID != identity.UserID(p.request.Caller.Request.Subject.ID) {
		return identity.ForbiddenError{}
	}
	record, err := p.state.source.readRecord(ctx, p.request.FactorProof.ID)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidProof) {
			return identity.ForbiddenError{}
		}
		return err
	}
	accepted := false
	defer func() {
		if !accepted {
			clear(record.Original.Signature)
		}
	}()
	if record.FactorAuthorityVersion == 0 || record.Original.CredentialID == string(p.request.CommandID) || record.Original.Proof.SessionID != s.SessionID || record.Original.Proof.SessionVersion != s.Version || record.Original.Proof.Proof != p.request.FactorProof {
		return identity.ForbiddenError{}
	}
	proof := auth.ReauthenticationProof{Proof: p.request.FactorProof, SessionID: s.SessionID, SessionVersion: s.Version, Action: trustedDeviceRevokeOperation().OperationID}
	use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(s.TenantID), Subject: string(s.UserID), Purpose: "identity.mfa.trusted-device-revoke", Audience: p.state.stepup.config.Audience}, SessionID: s.SessionID, SessionVersion: s.Version, Action: trustedDeviceRevokeOperation().OperationID, MaximumAge: p.state.config.MaximumAge}
	if err := p.state.validator.ValidateReauthenticationProof(ctx, proof, use); err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		if errors.Is(err, auth.ErrAuthenticationUnavailable) {
			return identity.UnavailableError{}
		}
		return identity.ForbiddenError{}
	}
	var version string
	var now time.Time
	err = p.state.shared.pool.Raw().QueryRow(ctx, trustedDeviceRevokeReadAuthoritySQL, string(p.request.TenantID), string(s.UserID)).Scan(&version, &now)
	if err != nil {
		return enrollmentReadError(ctx)
	}
	before, err := strconv.ParseUint(version, 10, 64)
	if err != nil || before == math.MaxUint64 || strconv.FormatUint(before, 10) != version || !trustedDeviceIssueTime(now) {
		return identity.UnavailableError{}
	}
	until, err := p.deadline(primary, record)
	if err != nil {
		return err
	}
	// The primary proof is stamped on the application clock; now is
	// database time.
	if at, err := sessionStampAt(now, s.Authentication.Proof.IssuedAt); err != nil || !at.Before(until) {
		return identity.ForbiddenError{}
	}
	snapshot, err := primary.Snapshot()
	if err != nil {
		return err
	}
	digest, err := p.state.intent(p.request)
	if err != nil {
		clear(snapshot)
		return err
	}
	op := trustedDeviceRevokeOperation()
	r := p.request
	b := identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, UserID: s.UserID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: p.state.shared.config.PolicyID, PolicyVersion: p.state.shared.config.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(r.CommandID), RecordID: string(s.UserID)}
	p.primary, p.input = primary, &trustedDeviceRevokeInput{Binding: b, DeviceID: r.DeviceID, Primary: snapshot, Record: record, Intent: digest, BeforeVersion: before, CreatedAt: now.UTC(), Until: until}
	accepted = true
	return nil
}

// A point lookup freezes the independent revocation-set version, including
// its genuine absence before the first revoke. Final Work compares it while
// holding the factor-authority serialization shared with device issuance.
const trustedDeviceRevokeReadAuthoritySQL = `SELECT COALESCE(a.version::text,'0'),clock_timestamp()
FROM identity.users u LEFT JOIN identity_mfa.trusted_device_revocation_authorities a ON a.tenant_id=u.tenant_id AND a.user_id=u.user_id
WHERE u.tenant_id=$1 AND u.user_id=$2 AND u.status='active'`

func (p *trustedDeviceRevokePhase) buildCommand() error {
	if p == nil || p.input == nil || p.primary == nil {
		return invalidAuthority()
	}
	i, b := p.input, p.input.Binding
	wire, err := encodeFactorVerificationRecord(i.Record)
	if err != nil {
		return err
	}
	defer clear(wire)
	digest := sha256.Sum256(wire)
	fields := []identity.FeatureField{
		{Name: "factor.proof", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(i.Record.Original.Proof.Proof.ID)}},
		{Name: "factor.proof-record", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "device.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: i.Intent[:]}},
		{Name: "device.all", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: i.DeviceID == ""}},
		{Name: "device.before", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: i.BeforeVersion}},
		{Name: "device.after", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: i.BeforeVersion + 1}},
		{Name: "device.created", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: i.CreatedAt}},
	}
	if i.DeviceID != "" {
		fields = append(fields, identity.FeatureField{Name: "device.target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(i.DeviceID)}})
	}
	c, err := p.primary.Command(b, fields)
	if err != nil {
		return err
	}
	original, err := p.primary.Original()
	if err != nil {
		return err
	}
	s, err := original.Bindings()
	if err != nil {
		return err
	}
	c, counters, err := p.state.shared.counters.PrepareCommandCounters(c, risk.Subject{User: string(b.UserID), Session: s.SessionID, Network: p.request.Network}, i.CreatedAt)
	if err != nil {
		return err
	}
	p.command, p.counters = c, counters
	l := p.lifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: i.CreatedAt, Action: b.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "user", ID: string(b.UserID)}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "user", "aggregate.id": string(b.UserID), "aggregate.before_version": strconv.FormatUint(l.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(l.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return err
	}
	auditDigest, err := kernel.FeatureAuditBindingDigest(b, trustedDeviceRevokeOperation(), "user", seed)
	if err != nil {
		return err
	}
	p.plan, err = p.coordinator.PrepareFeaturePreparationPlan(c, kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: trustedDeviceRevokeOperation()}, SubjectType: "user", Lifecycle: &l, CommandCounters: &counters, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: auditDigest}}})
	return err
}

func (p *trustedDeviceRevokePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.input == nil || c != p.command || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: trustedDeviceRevokeOperation()}) || plan.SubjectType != "user" || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || plan.CommandCounters == nil || *plan.CommandCounters != p.counters || plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil || plan.RiskEvidence != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil || len(plan.Audits) != 1 {
		return invalidAuthority()
	}
	a := plan.Audits[0]
	if !a.Required || a.EventType != trustedDeviceRevokeOperation().OperationID || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" {
		return invalidAuthority()
	}
	return nil
}

func (p *trustedDeviceRevokePhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(c, plan)
}

func (p *trustedDeviceRevokePhase) lockProof(ctx context.Context, w kernel.Work, used bool) error {
	i, b := p.input, p.input.Binding
	if err := lockFactorVerificationUse(ctx, w, i.Record, b, used); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	proof := i.Record.Original.Proof
	use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(b.TenantID), Subject: string(b.UserID), Purpose: "identity.mfa.trusted-device-revoke", Audience: p.state.stepup.config.Audience, Now: now}, SessionID: proof.SessionID, SessionVersion: proof.SessionVersion, Action: b.OperationID, MaximumAge: p.state.config.MaximumAge}
	if proof.Validate(use) != nil || now.Before(i.CreatedAt) || !now.Before(i.Until) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *trustedDeviceRevokePhase) admit(ctx context.Context, w kernel.Work, c identity.Command, preparation bool) error {
	if p == nil || p.input == nil || p.primary == nil || c != p.command {
		return invalidAuthority()
	}
	var err error
	if preparation {
		err = p.primary.Admit(ctx, w, p, c)
	} else {
		err = p.primary.Check(ctx, w, p, c)
	}
	if err != nil {
		return err
	}
	i := p.input
	if err := RequireTOTPSessionFactor(ctx, w, p, i.Binding.UserID, i.Record.Original.CredentialID, TOTPSessionFactorState{EnrollmentVersion: i.Record.Original.CredentialVersion, AuthorityVersion: i.Record.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := p.lockProof(ctx, w, false); err != nil {
		return err
	}
	before, err := lockTrustedDeviceRevokeAuthority(ctx, trustedDeviceRevokeWorkQuery(w.Query), i.Binding)
	if err != nil {
		return err
	}
	if before != i.BeforeVersion {
		return identity.ConflictError{CommandID: i.Binding.CommandID}
	}
	return nil
}

func (p *trustedDeviceRevokePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.admit(ctx, w, c, true)
}

type trustedDeviceRevokeAdmission struct {
	phase *trustedDeviceRevokePhase
	risk  risk.ProtectedProviderAdmission
}

func (a *trustedDeviceRevokeAdmission) Check(ctx context.Context) error {
	if ctx == nil || a == nil || a.phase == nil || a.phase.input == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	// CreatedAt is database time and now is the application clock.
	now := time.Now().UTC()
	if at, err := sessionStampAt(now, a.phase.input.CreatedAt); err != nil || !at.Before(a.phase.input.Until) {
		return identity.ForbiddenError{}
	}
	return a.risk.CheckAt(ctx, now)
}

func (p *trustedDeviceRevokePhase) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if p == nil || c != p.command {
		return nil, invalidAuthority()
	}
	scope := risk.Context{Tenant: string(p.request.TenantID), Operation: risk.Action(trustedDeviceRevokeOperation().OperationID), Attempt: string(p.request.CommandID)}
	assessment, err := p.state.shared.config.Risk.Evaluation.EvaluateProtectedProviders(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing})
	if err != nil {
		return nil, enrollmentReadError(ctx)
	}
	admission, err := p.state.shared.custody.Prepare(ctx, assessment, scope)
	if err != nil {
		return nil, err
	}
	a := &trustedDeviceRevokeAdmission{phase: p, risk: admission}
	return a, a.Check(ctx)
}

func (p *trustedDeviceRevokePhase) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, invalidAuthority()
}

func (a *trustedDeviceRevokeAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	if err := a.Check(ctx); err != nil {
		return nil, err
	}
	p := a.phase
	out := trustedDeviceRevokeOutput{Schema: 1, Generation: generation, Input: *p.input, Risk: enrollmentStoredRisk(a.risk.Prepared())}
	plain, err := json.Marshal(out)
	if err != nil {
		return nil, invalidAuthority()
	}
	defer clear(plain)
	aad, err := p.aad(generation)
	if err != nil {
		return nil, err
	}
	return (&totpEnrollmentPhase{state: p.state.shared}).seal(ctx, aad, plain)
}

func (p *trustedDeviceRevokePhase) restoreOutput(ctx context.Context, generation uint64, wire []byte) error {
	aad, err := p.aad(generation)
	if err != nil {
		return err
	}
	plain, err := (&totpEnrollmentPhase{state: p.state.shared}).open(ctx, aad, wire)
	if err != nil {
		return err
	}
	defer clear(plain)
	var out trustedDeviceRevokeOutput
	accepted := false
	defer func() {
		if !accepted {
			clear(out.Input.Primary)
			clear(out.Input.Record.Original.Signature)
		}
	}()
	if decodeEnrollmentJSON(plain, &out) != nil || out.Schema != 1 || out.Generation != generation {
		return invalidAuthority()
	}
	i := &out.Input
	digest, err := p.state.intent(p.request)
	if err != nil {
		return err
	}
	if !hmac.Equal(digest[:], i.Intent[:]) {
		return identity.ConflictError{CommandID: p.request.CommandID}
	}
	b, r := i.Binding, p.request
	if b.ValidateFor(trustedDeviceRevokeOperation()) != nil || b.CommandID != r.CommandID || b.TenantID != r.TenantID || b.UserID != identity.UserID(r.Caller.Request.Subject.ID) || b.ActorID != identity.ActorID(r.Caller.Request.Subject.ID) || b.ActorKind != authorization.SubjectUser || b.RecordID != string(b.UserID) || b.PolicyID != p.state.shared.config.PolicyID || b.PolicyVersion != p.state.shared.config.Coordinator.AdmissionPolicy.PolicyVersion || b.CorrelationID != string(b.CommandID) || i.DeviceID != r.DeviceID || i.Record.FactorAuthorityVersion == 0 || i.Record.Original.Proof.Proof != r.FactorProof || i.BeforeVersion == math.MaxUint64 || len(i.Primary) < 1 || len(i.Primary) > 32768 || !trustedDeviceIssueTime(i.CreatedAt) || !i.CreatedAt.Before(i.Until) {
		return identity.ForbiddenError{}
	}
	if _, err := encodeFactorVerificationRecord(i.Record); err != nil {
		return err
	}
	primary, err := p.state.config.Primary.RestoreTrustedDeviceRevoke(ctx, r, i.Primary)
	if err != nil {
		return err
	}
	original, err := primary.Original()
	if err != nil {
		return err
	}
	s, err := original.Bindings()
	if err != nil || s.TenantID != b.TenantID || s.UserID != b.UserID || i.Record.Original.Proof.SessionID != s.SessionID || i.Record.Original.Proof.SessionVersion != s.Version || !stampsOrdered(i.CreatedAt, s.Authentication.Proof.IssuedAt) || i.Record.Original.Issuer != p.state.stepup.config.Issuer || i.Record.Original.Environment != p.state.stepup.config.Environment {
		return identity.ForbiddenError{}
	}
	until, err := p.deadline(primary, i.Record)
	if err != nil || !until.Equal(i.Until) {
		return identity.ForbiddenError{}
	}
	scope := risk.Context{Tenant: string(r.TenantID), Operation: risk.Action(trustedDeviceRevokeOperation().OperationID), Attempt: string(r.CommandID)}
	admission, err := p.state.shared.custody.Restore(ctx, risk.PreparedProtectedProviderAdmission(out.Risk), scope)
	if err != nil {
		return err
	}
	p.destroy()
	p.input, p.primary, p.output, p.risk = i, primary, &out, admission
	accepted = true
	return nil
}

func (p *trustedDeviceRevokePhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if p == nil || c != p.command {
		return identity.Command{}, kernel.CommandPlan{}, invalidAuthority()
	}
	if err := p.restoreOutput(ctx, generation, wire); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	return p.command, p.plan, nil
}

func (p *trustedDeviceRevokePhase) RestoreFeatureAdmission(ctx context.Context, c identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, c, generation, wire); err != nil {
		return nil, err
	}
	a := &trustedDeviceRevokeAdmission{phase: p, risk: p.risk}
	return a, a.Check(ctx)
}

func (p *trustedDeviceRevokePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if p == nil || p.input == nil || p.output == nil || c != p.command {
		return identity.FeatureReceipt{}, invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.admit(ctx, w, c, false); err != nil {
		return identity.FeatureReceipt{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.risk.CheckAt(ctx, now); err != nil {
		return identity.FeatureReceipt{}, err
	}
	i := p.input
	effect, err := stageTrustedDeviceRevokeRows(ctx, trustedDeviceRevokeWorkStore(w), i.Binding, i.DeviceID, now)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if len(effect.Rows) == 0 {
		// The public completed result requires 1..100 actual invalidations. A
		// foreign, absent or already-revoked target cannot consume fresh proof.
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if effect.AuthorityBefore != i.BeforeVersion || effect.AuthorityAfter != i.BeforeVersion+1 {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: i.Binding.CommandID}
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(i.Binding.CommandID))
	n, err := w.Exec(ctx, `UPDATE identity_mfa.factor_verifications SET used_command_id=$4,used_purpose=$5,used_at=$6 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL`, string(i.Binding.TenantID), string(i.Binding.UserID), string(i.Record.Original.Proof.Proof.ID), id, i.Binding.OperationID, now)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: i.Binding.CommandID}
	}
	p.effect = &effect
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	l := p.lifecycle()
	return identity.FeatureReceipt{Operation: trustedDeviceRevokeOperation(), BeforeVersion: l.BeforeVersion, AfterVersion: l.AfterVersion}, nil
}

func (p *trustedDeviceRevokePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p == nil || p.input == nil || p.effect == nil || c != p.command {
		return invalidAuthority()
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return err
	}
	i := p.input
	if err := RequireTOTPSessionFactor(ctx, w, p, i.Binding.UserID, i.Record.Original.CredentialID, TOTPSessionFactorState{EnrollmentVersion: i.Record.Original.CredentialVersion, AuthorityVersion: i.Record.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := p.lockProof(ctx, w, true); err != nil {
		return err
	}
	actual, err := recoverTrustedDeviceRevokeRows(ctx, trustedDeviceRevokeWorkQuery(w.Query), i.Binding, i.DeviceID)
	if err != nil {
		return err
	}
	if actual.AuthorityBefore != i.BeforeVersion || actual.AuthorityAfter != i.BeforeVersion+1 || len(actual.Rows) != len(p.effect.Rows) {
		return identity.UnavailableError{}
	}
	for index, row := range actual.Rows {
		if row != p.effect.Rows[index] {
			return identity.UnavailableError{}
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.risk.CheckAt(ctx, now)
}

func (p *trustedDeviceRevokePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, l, err := w.FeatureScope(p)
	if err != nil || f.Operation != trustedDeviceRevokeOperation() || f.Contributor != p.Descriptor() || l.EventType != trustedDeviceRevokedEvent || l.BeforeVersion == math.MaxUint64 || l.AfterVersion != l.BeforeVersion+1 {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	// This callback only reconciles an expired pending original journal. The
	// coordinator holds its original writer locks, so absence of this atomic
	// mutation's immutable tombstones proves no participant effect committed.
	effect, err := recoverTrustedDeviceRevokeRows(ctx, trustedDeviceRevokeRecoveryQuery(w), b, "")
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if len(effect.Rows) == 0 {
		return kernel.RecoveryNotCommitted, nil
	}
	if effect.AuthorityBefore != l.BeforeVersion || effect.AuthorityAfter != l.AfterVersion {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}

func (p *trustedDeviceRevokePhase) destroy() {
	if p.input != nil {
		clear(p.input.Primary)
		clear(p.input.Record.Original.Signature)
		p.input = nil
	}
	p.output = nil
}

var _ kernel.FeatureAdmissionPreparationContributor = (*trustedDeviceRevokePhase)(nil)
var _ kernel.FeatureCommitContributor = (*trustedDeviceRevokePhase)(nil)
var _ kernel.RecoveryContributor = (*trustedDeviceRevokePhase)(nil)
