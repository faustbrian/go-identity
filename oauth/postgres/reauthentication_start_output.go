package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type reauthenticationBinding struct {
	Input                                             reauthenticationStartInput
	CallbackCommandID                                 identity.CommandID
	State, Nonce, Challenge                           string
	StateKeyVersion, PKCEKeyVersion, ReplayKeyVersion uint32
	StateDigest, PKCECommitment                       [32]byte
	IssuedAt, ExpiresAt                               time.Time
}
type reauthenticationStoredTransaction struct {
	Binding reauthenticationBinding
	State   rpStoredGrant
}
type reauthenticationStartOutput struct {
	Binding                                                        reauthenticationBinding
	Generation                                                     uint64
	BindingCiphertext, PKCECiphertext, StateCiphertext, Checkpoint []byte
	Plan                                                           rpStoredIssuancePlan
}

func (s *ReauthenticationService) bindingAAD(tenant identity.TenantID, p oauth.ProviderProfile, transaction string, digest [32]byte, purpose string) (envelope.Context, error) {
	if purpose != "binding" && purpose != "state-proof" {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	binding, err := newRPVerifierBinding(string(tenant), p, transaction, digest, "identity.oauth.reauthentication-start")
	if err != nil {
		return envelope.Context{}, err
	}
	aad, err := binding.aad()
	if err != nil {
		return envelope.Context{}, err
	}
	d := sha256.Sum256(aad.AdditionalData())
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-reauthentication-" + purpose + "-v1", "binding": base64.RawURLEncoding.EncodeToString(d[:])})
}
func (p *reauthenticationStartPhase) outputAAD(generation uint64) (envelope.Context, error) {
	if p.input == nil || generation == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return p.service.aad("start-output", struct {
		Input      reauthenticationStartInput
		Generation uint64
	}{*p.input, generation})
}
func (p *reauthenticationStartPhase) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if err := p.ValidateFeaturePreparation(c, kernel.CommandPlan{}); err != nil {
		return nil, err
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	s, input := p.service, *p.input
	b := input.binding()
	var state, nonce, raw [32]byte
	defer clear(state[:])
	defer clear(nonce[:])
	defer clear(raw[:])
	for _, v := range [][]byte{state[:], nonce[:], raw[:]} {
		if _, err := rand.Read(v); err != nil {
			return nil, identity.UnavailableError{}
		}
	}
	callbackID, err := identity.NewCommandID()
	if err != nil {
		return nil, err
	}
	verifier := []byte(base64.RawURLEncoding.EncodeToString(raw[:]))
	defer clear(verifier)
	challenge := sha256.Sum256(verifier)
	digest := rpStateDigest(s.config.StateKeys[s.config.CurrentStateKeyVersion], s.config.CurrentStateKeyVersion, b.TenantID, input.Provider.ID, state[:])
	vb, err := newRPVerifierBinding(string(b.TenantID), input.Provider, b.RecordID, digest, b.OperationID)
	if err != nil {
		return nil, err
	}
	issued := input.Started.UTC().Truncate(time.Second)
	sealed, err := s.verifiers.seal(ctx, vb, verifier, issued, input.ExpiresAt)
	if err != nil {
		return nil, err
	}
	retained := reauthenticationBinding{Input: input, CallbackCommandID: callbackID, State: base64.RawURLEncoding.EncodeToString(state[:]), Nonce: base64.RawURLEncoding.EncodeToString(nonce[:]), Challenge: base64.RawURLEncoding.EncodeToString(challenge[:]), StateKeyVersion: s.config.CurrentStateKeyVersion, StateDigest: digest, PKCEKeyVersion: sealed.keyVersion, PKCECommitment: sealed.commitment, ReplayKeyVersion: s.config.Capability.CurrentReplayKeyVersion, IssuedAt: issued, ExpiresAt: input.ExpiresAt}
	wire, err := json.Marshal(retained)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(wire)
	clear(wire)
	prepared, err := s.issuer.Prepare(ctx, b, []capability.Payload{{Version: 1, Issuer: s.config.Capability.Crypto.Issuer, Audiences: []string{s.config.Capability.Audience}, Subject: string(b.UserID), Tenant: string(b.TenantID), Resource: b.RecordID, Operation: kernel.OAuthReauthenticationCallbackPurpose, IssuedAt: issued, NotBefore: issued, ExpiresAt: input.ExpiresAt, CorrelationID: b.CorrelationID, MaxUses: 1, Caveats: map[string]string{"identity.oauth.reauthentication.binding": base64.RawURLEncoding.EncodeToString(d[:])}}})
	if err != nil {
		return nil, err
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return nil, identity.ForbiddenError{}
	}
	baad, err := s.bindingAAD(b.TenantID, input.Provider, b.RecordID, digest, "binding")
	if err != nil {
		return nil, err
	}
	bindingCipher, err := s.seal(ctx, baad, reauthenticationStoredTransaction{retained, rpStoredGrant(plan.Grants[0])})
	if err != nil {
		return nil, err
	}
	paad, err := s.bindingAAD(b.TenantID, input.Provider, b.RecordID, digest, "state-proof")
	if err != nil {
		return nil, err
	}
	var proofCipher []byte
	checkpoint, err := s.checkpoint.CheckpointPreparation(ctx, prepared, generation, func(ctx context.Context, index uint16, wire []byte) error {
		if index != 0 || len(proofCipher) != 0 {
			return identity.ForbiddenError{}
		}
		var e error
		proofCipher, e = s.sealBytes(ctx, paad, wire)
		return e
	})
	if err != nil {
		return nil, err
	}
	out := reauthenticationStartOutput{Binding: retained, Generation: generation, BindingCiphertext: bindingCipher, PKCECiphertext: sealed.ciphertext, StateCiphertext: proofCipher, Checkpoint: checkpoint, Plan: rpStoredIssuancePlan{Contributor: plan.Contributor, Grants: []rpStoredGrant{rpStoredGrant(plan.Grants[0])}}}
	return s.seal(ctx, aad, out)
}
func (s *ReauthenticationService) validateBinding(v reauthenticationBinding) error {
	b := v.Input.binding()
	provider := s.providers[v.Input.Provider.ID]
	original, err := v.Input.original()
	if err != nil || provider == nil || !reflect.DeepEqual(provider.Profile(), v.Input.Provider) || v.Input.Profile != s.profile || b.ValidateFor(kernel.OAuthRPReauthenticationStartOperation()) != nil || v.CallbackCommandID == b.CommandID || v.StateDigest == ([32]byte{}) || v.PKCECommitment == ([32]byte{}) || s.config.StateKeys[v.StateKeyVersion] == ([32]byte{}) || s.verifiers.commitmentKeys[v.PKCEKeyVersion] == nil || s.config.Capability.RetainedReplayKeys[v.ReplayKeyVersion] == ([32]byte{}) || !v.IssuedAt.Equal(v.Input.Started.UTC().Truncate(time.Second)) || !v.ExpiresAt.Equal(v.Input.ExpiresAt) || !rpVerifierLifetime(v.IssuedAt, v.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(v.CallbackCommandID)); err != nil {
		return identity.ForbiddenError{}
	}
	_, credential, _, err := sessionpg.OriginalOAuthSessionAdmission(s.config.Session.Profile, original, b)
	if err != nil || credential != kernel.CredentialAdmission(v.Input.Account.Credential) || v.Input.Account.Account.TenantID != b.TenantID || v.Input.Account.Account.UserID != b.UserID || v.Input.Account.Account.Provider != v.Input.Provider.ID || v.Input.Account.Account.Issuer != v.Input.Provider.Issuer || v.Input.ProviderEpoch == 0 {
		return identity.ForbiddenError{}
	}
	for _, value := range []string{v.State, v.Nonce, v.Challenge} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
		valid := err == nil && len(raw) == 32 && len(value) == 43
		clear(raw)
		if !valid {
			return identity.ForbiddenError{}
		}
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(v.State)
	defer clear(raw)
	if rpStateDigest(s.config.StateKeys[v.StateKeyVersion], v.StateKeyVersion, b.TenantID, v.Input.Provider.ID, raw) != v.StateDigest {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *reauthenticationStartPhase) restore(ctx context.Context, generation uint64, wire []byte) (reauthenticationStartOutput, capabilitypg.PreparedIssuance, kernel.CapabilityIssuancePlan, error) {
	var out reauthenticationStartOutput
	aad, err := p.outputAAD(generation)
	if err != nil {
		return out, capabilitypg.PreparedIssuance{}, kernel.CapabilityIssuancePlan{}, err
	}
	if err := p.service.open(ctx, aad, wire, 1<<20, &out); err != nil {
		return out, capabilitypg.PreparedIssuance{}, kernel.CapabilityIssuancePlan{}, err
	}
	if out.Generation != generation || !reflect.DeepEqual(out.Binding.Input, *p.input) || p.service.validateBinding(out.Binding) != nil || len(out.Plan.Grants) != 1 || out.Plan.Grants[0].Purpose != kernel.OAuthReauthenticationCallbackPurpose || out.Plan.Grants[0].MaxUses != 1 || !out.Plan.Grants[0].ExpiresAt.Equal(out.Binding.ExpiresAt) || len(out.PKCECiphertext) == 0 || len(out.StateCiphertext) == 0 || len(out.BindingCiphertext) == 0 {
		return reauthenticationStartOutput{}, capabilitypg.PreparedIssuance{}, kernel.CapabilityIssuancePlan{}, identity.ForbiddenError{}
	}
	plan := out.Plan.native()
	prepared, err := p.service.checkpoint.RestorePreparation(ctx, p.input.binding(), generation, plan, out.Checkpoint)
	return out, prepared, plan, err
}

func (p *reauthenticationStartPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.service == nil || p.input == nil {
		return identity.ForbiddenError{}
	}
	expected, counter, err := p.command()
	want, _ := expected.Feature()
	got, ok := c.Feature()
	bearer, present := c.SessionToken()
	original, e := p.input.original()
	if err != nil || e != nil || !ok || !present || got.Binding != want.Binding || got.Operation != want.Operation || !sameRPFields(got.Fields, want.Fields) || !p.service.possesses(got.Binding.TenantID, bearer, p.request.CSRFToken, original) {
		return identity.ForbiddenError{}
	}
	if plan.Feature != nil && (*plan.Feature != p.registration() || plan.CommandCounters == nil || *plan.CommandCounters != counter || plan.SubjectType != "oauth_transaction" || plan.Lifecycle == nil || *plan.Lifecycle != rpStartLifecycle()) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *reauthenticationStartPhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	if plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil {
		return identity.ForbiddenError{}
	}
	return p.ValidateFeatureCommand(c, plan)
}
func (p *reauthenticationStartPhase) plan(ctx context.Context, registry *kernel.ContributorRegistry, counter kernel.CommandCounterPlan) (kernel.CommandPlan, error) {
	a, err := reauthenticationAudit(ctx, p.input.binding(), kernel.OAuthRPReauthenticationStartOperation(), "oauth_transaction", "identity.oauth.start_authorization", "standard", p.input.Started, p.service.config.AuditRetentionPolicyVersion)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	f, life := p.registration(), rpStartLifecycle()
	owners := registry.Descriptors()
	if len(owners) != 6 || owners[5] != p.service.issuer.Descriptor() {
		return kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	return kernel.CommandPlan{Contributors: owners[:5], Feature: &f, SubjectType: "oauth_transaction", CommandCounters: &counter, Lifecycle: &life, Audits: []kernel.AuditPlan{a}}, nil
}
func (p *reauthenticationStartPhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if err := p.ValidateFeaturePreparation(c, kernel.CommandPlan{}); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	_, _, issuance, err := p.restore(ctx, generation, wire)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	_, registry, err := p.service.coordinator(p, true)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	_, counter, err := p.command()
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	plan, err := p.plan(ctx, registry, counter)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	plan.Contributors = append(plan.Contributors, p.service.issuer.Descriptor())
	plan.CapabilityIssuance = &issuance
	return c, plan, nil
}
func (p *reauthenticationStartPhase) check(ctx context.Context, w kernel.Work, c identity.Command, apply bool) error {
	if err := p.ValidateFeatureCommand(c, kernel.CommandPlan{}); err != nil {
		return err
	}
	b, f, life, err := w.FeatureScope(p)
	if err != nil || f != p.registration() || b != p.input.binding() || life != rpStartLifecycle() {
		return identity.ForbiddenError{}
	}
	if apply {
		if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
			return err
		}
	}
	if err := p.service.checkOriginal(ctx, w, p, *p.input, c, p.request.Session, p.request.CSRFToken); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil || now.Before(p.input.Started) || !now.Before(p.input.ValidUntil) || !now.Before(p.input.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *reauthenticationStartPhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.check(ctx, w, c, false)
}
func (p *reauthenticationStartPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.check(ctx, w, c, false)
}
func (p *reauthenticationStartPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.check(ctx, w, c, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer clear(wire)
	out, prepared, _, err := p.restore(ctx, generation, wire)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	b, v := p.input.binding(), out.Binding
	original, err := p.input.original()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := original.Bindings()
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	n, err := w.Exec(ctx, `INSERT INTO `+rpQuotedSchema(p.service.config.Schema)+`.transactions(tenant_id,transaction_id,origin_command_id,operation,user_id,session_id,session_version,provider_id,configuration_version,issuer,client_id,redirect_uri,response_mode,state_key_version,state_digest,pkce_key_version,pkce_commitment,pkce_ciphertext,state_proof_ciphertext,binding_ciphertext,issued_at,expires_at,version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'query',$13,$14,$15,$16,$17,$18,$19,$20,$21,1)`, string(b.TenantID), b.RecordID, id, b.OperationID, string(b.UserID), spec.SessionID, spec.Version, v.Input.Provider.ID, v.Input.Provider.Version, v.Input.Provider.Issuer, v.Input.Provider.ClientID, v.Input.Provider.RedirectURI, v.StateKeyVersion, v.StateDigest[:], v.PKCEKeyVersion, v.PKCECommitment[:], out.PKCECiphertext, out.StateCiphertext, out.BindingCiphertext, v.IssuedAt, v.ExpiresAt)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	if err := p.service.issuer.Stage(ctx, w, prepared); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.OAuthRPReauthenticationStartOperation(), AfterVersion: 1}, nil
}
func (p *reauthenticationStartPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, err := w.Scope()
	if err != nil || b.ValidateFor(kernel.OAuthRPReauthenticationStartOperation()) != nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	rows, err := w.Query(ctx, `SELECT user_id,transaction_id,operation FROM `+rpQuotedSchema(p.service.config.Schema)+`.transactions WHERE tenant_id=$1 AND origin_command_id=$2`, string(b.TenantID), id)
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
	var user, transaction, operation string
	if rows.Scan(&user, &transaction, &operation) != nil || rows.Next() || rows.Err() != nil || user != string(b.UserID) || transaction != b.RecordID || operation != b.OperationID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
func (p *reauthenticationStartPhase) committed(ctx context.Context) (ReauthenticationStartResult, error) {
	b := p.input.binding()
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	var wire []byte
	var digest [32]byte
	var raw []byte
	var expires, now time.Time
	err := p.service.pool.Raw().QueryRow(ctx, `SELECT binding_ciphertext,state_digest,expires_at,clock_timestamp() FROM `+rpQuotedSchema(p.service.config.Schema)+`.transactions WHERE tenant_id=$1 AND transaction_id=$2 AND origin_command_id=$3 AND operation=$4 AND version=1 AND secrets_erased_at IS NULL`, string(b.TenantID), b.RecordID, id, b.OperationID).Scan(&wire, &raw, &expires, &now)
	if err != nil || len(raw) != 32 || !now.Before(expires) {
		return ReauthenticationStartResult{}, identity.ForbiddenError{}
	}
	copy(digest[:], raw)
	aad, err := p.service.bindingAAD(b.TenantID, p.input.Provider, b.RecordID, digest, "binding")
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	var stored reauthenticationStoredTransaction
	if err := p.service.open(ctx, aad, wire, 65536, &stored); err != nil {
		return ReauthenticationStartResult{}, err
	}
	if !reflect.DeepEqual(stored.Binding.Input, *p.input) || p.service.validateBinding(stored.Binding) != nil {
		return ReauthenticationStartResult{}, identity.ForbiddenError{}
	}
	current, err := p.service.readOriginal(ctx, b.TenantID, p.request.Session, p.request.CSRFToken, b.UserID)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	fields, err := sessionpg.OriginalSessionFields(current.Session)
	if err != nil || !sameRPFields(fields, p.input.Session) {
		return ReauthenticationStartResult{}, identity.ForbiddenError{}
	}
	if err := p.service.authorize(ctx, p.request.Caller, now.UTC()); err != nil {
		return ReauthenticationStartResult{}, err
	}
	request, err := p.service.providers[p.input.Provider.ID].ReauthenticationAuthorization(ctx, oauth.AuthorizationParameters{State: stored.Binding.State, Nonce: stored.Binding.Nonce, PKCEChallenge: stored.Binding.Challenge})
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	return ReauthenticationStartResult{CommandID: b.CommandID, TransactionID: b.RecordID, Authorization: request, ExpiresAt: expires}, nil
}

func reauthenticationAudit(ctx context.Context, b identity.CommandBinding, op identity.FeatureOperation, subject, action, retention string, now time.Time, version uint64) (kernel.AuditPlan, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: action, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": retention}})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, subject, record)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	return kernel.AuditPlan{EventType: action, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: version, RetentionClass: retention, BindingDigest: digest}, nil
}

// Keep scalar formatting independent of locale and native numeric drivers.
func versionDecimal(v uint64) string { return strconv.FormatUint(v, 10) }
