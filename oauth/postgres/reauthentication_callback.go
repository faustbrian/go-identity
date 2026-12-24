package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func reauthenticationOperation() identity.FeatureOperation {
	return identity.OAuthReauthenticationOperation()
}

type reauthenticationFlow struct {
	binding  reauthenticationBinding
	state    kernel.CapabilityPlan
	proof    capability.Proof
	pkce     rpSealedVerifier
	loadedAt time.Time
	erased   bool
}

func (f *reauthenticationFlow) destroy() {
	_ = f.proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	clear(f.pkce.ciphertext)
	f.proof = capability.Proof{}
	f.pkce = rpSealedVerifier{}
}

// Lookup resolves only this distinct native operation. The opaque original
// state commits tenant and configured provider; no callback subject is accepted.
// It opens no verifier. Existing journal reservation is still mandatory before
// GenerateFeaturePreparation can release PKCE or call the provider once.
func (s *ReauthenticationService) loadCallback(ctx context.Context, r ReauthenticationCallbackRequest) (out reauthenticationFlow, err error) {
	defer func() {
		if err != nil {
			out.destroy()
			out = reauthenticationFlow{}
		}
	}()
	var state []byte
	if err := r.Input.Use(ctx, func(_ context.Context, _ []byte, raw []byte) error {
		var e error
		state, e = base64.RawURLEncoding.Strict().DecodeString(string(raw))
		if e != nil || len(state) != 32 || len(raw) != 43 {
			clear(state)
			return identity.ForbiddenError{}
		}
		return nil
	}); err != nil {
		return out, err
	}
	defer clear(state)
	var providers []string
	var versions []int64
	var digests [][]byte
	for provider := range s.providers {
		for version, key := range s.config.StateKeys {
			d := rpStateDigest(key, version, r.TenantID, provider, state)
			providers = append(providers, provider)
			versions = append(versions, int64(version))
			digests = append(digests, d[:])
		}
	}
	rows, err := s.pool.Raw().Query(ctx, `SELECT t.transaction_id,t.provider_id,t.state_digest,t.binding_ciphertext,t.pkce_ciphertext,t.state_proof_ciphertext,t.version::text,t.issued_at,t.expires_at,clock_timestamp()
 FROM `+rpQuotedSchema(s.config.Schema)+`.transactions t
 JOIN unnest($2::text[],$3::bigint[],$4::bytea[]) AS k(provider_id,key_version,digest)
 ON t.provider_id=k.provider_id AND t.state_key_version=k.key_version AND t.state_digest=k.digest
 WHERE t.tenant_id=$1 AND t.operation='identity.oauth.reauthentication-start' LIMIT 2`, string(r.TenantID), providers, versions, digests)
	if err != nil {
		return out, reauthenticationReadError(ctx)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return out, reauthenticationReadError(ctx)
		}
		return out, identity.ForbiddenError{}
	}
	var transaction, provider, version string
	var digest, wire, pkce, proof []byte
	var issued, expires, now time.Time
	if rows.Scan(&transaction, &provider, &digest, &wire, &pkce, &proof, &version, &issued, &expires, &now) != nil || rows.Next() || rows.Err() != nil || len(digest) != 32 {
		return out, reauthenticationReadError(ctx)
	}
	rows.Close()
	configured := s.providers[provider]
	if configured == nil {
		return out, identity.ForbiddenError{}
	}
	var d [32]byte
	copy(d[:], digest)
	aad, err := s.bindingAAD(r.TenantID, configured.Profile(), transaction, d, "binding")
	if err != nil {
		return out, err
	}
	var stored reauthenticationStoredTransaction
	if err := s.open(ctx, aad, wire, 65536, &stored); err != nil {
		return out, err
	}
	v := stored.Binding
	b := v.Input.binding()
	original, err := v.Input.original()
	if err != nil || s.validateBinding(v) != nil || b.TenantID != r.TenantID || b.RecordID != transaction || v.StateDigest != d || !v.IssuedAt.Equal(issued) || !v.ExpiresAt.Equal(expires) || b.UserID != identity.UserID(r.Caller.Request.Subject.ID) || !s.possesses(r.TenantID, r.Session, r.CSRFToken, original) || (version != "1" && version != "2") {
		return out, identity.ForbiddenError{}
	}
	if err := r.Input.Use(ctx, func(_ context.Context, _ []byte, state []byte) error {
		if !bytes.Equal(state, []byte(v.State)) {
			return identity.ForbiddenError{}
		}
		return nil
	}); err != nil {
		return out, err
	}
	plan := kernel.CapabilityPlan(stored.State)
	if plan.Purpose != kernel.OAuthReauthenticationCallbackPurpose || plan.MaxUses != 1 || plan.ProofFingerprint == ([32]byte{}) || plan.ReplayDigest == ([32]byte{}) || plan.ReplayKeyVersion != v.ReplayKeyVersion || !plan.ExpiresAt.Equal(v.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	out = reauthenticationFlow{binding: v, state: plan, loadedAt: now.UTC(), erased: version == "2"}
	if out.erased {
		return out, nil
	}
	if now.Before(v.Input.Started) || !now.Before(v.ExpiresAt) || len(pkce) == 0 || len(proof) == 0 {
		return out, identity.ForbiddenError{}
	}
	paad, err := s.bindingAAD(r.TenantID, v.Input.Provider, transaction, d, "state-proof")
	if err != nil {
		return out, err
	}
	raw, err := s.openBytes(ctx, paad, proof, 65536)
	if err != nil {
		return out, err
	}
	defer clear(raw)
	out.proof, err = capability.ParseProof(string(raw), s.config.Capability.Crypto.Limits)
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	verify := crossClockCapabilityConfig(s.config.Capability.Crypto)
	crypto, err := capability.NewService(verify)
	if err != nil {
		return out, err
	}
	grant, err := crypto.Verify(ctx, out.proof, kernel.OAuthReauthenticationCallbackPurpose, s.config.Capability.Audience)
	if err != nil {
		return out, err
	}
	frame, err := json.Marshal(v)
	if err != nil {
		return out, err
	}
	d = sha256.Sum256(frame)
	clear(frame)
	payload := grant.Payload()
	if !crossClockCapabilityCurrent(verify, grant) || payload.CorrelationID != b.CorrelationID || len(payload.Caveats) != 1 || !payload.IssuedAt.Equal(v.IssuedAt) || !payload.ExpiresAt.Equal(v.ExpiresAt) || grant.Authorize(capability.Use{Issuer: s.config.Capability.Crypto.Issuer, Audience: s.config.Capability.Audience, Subject: string(b.UserID), Tenant: string(b.TenantID), Resource: b.RecordID, Operation: kernel.OAuthReauthenticationCallbackPurpose, Caveats: map[string]string{"identity.oauth.reauthentication.binding": base64.RawURLEncoding.EncodeToString(d[:])}}) != nil {
		return out, identity.ForbiddenError{}
	}
	actual, err := s.issuer.PrepareOAuthReauthenticationConsumption(ctx, b, out.proof, v.ReplayKeyVersion)
	if err != nil {
		return out, err
	}
	if actual != plan || grant.EnvelopeDigest() != plan.ProofFingerprint {
		return out, identity.ForbiddenError{}
	}
	out.pkce = rpSealedVerifier{ciphertext: bytes.Clone(pkce), keyVersion: v.PKCEKeyVersion, commitment: v.PKCECommitment}
	return out, nil
}

type reauthenticationPhase struct {
	service     *ReauthenticationService
	request     ReauthenticationCallbackRequest
	flow        reauthenticationFlow
	original    identity.Command
	command     identity.Command
	declaration kernel.CommandPlan
	execution   *reauthenticationExecution
}

func (*reauthenticationPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.reauthentication", Version: 1}
}
func (*reauthenticationPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{reauthenticationOperation()}
}
func (p *reauthenticationPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: reauthenticationOperation()}
}
func (p *reauthenticationPhase) binding() identity.CommandBinding {
	b := p.flow.binding.Input.binding()
	op := reauthenticationOperation()
	b.CommandID = p.flow.binding.CallbackCommandID
	b.RecordID = string(b.CommandID)
	b.CorrelationID = string(b.CommandID)
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	return b
}
func (p *reauthenticationPhase) callbackCommand(ctx context.Context) (identity.Command, kernel.CommandCounterPlan, error) {
	wire, err := json.Marshal(p.flow.binding)
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, err
	}
	defer clear(wire)
	mac := hmac.New(sha256.New, p.service.config.IntentKey[:])
	_, _ = mac.Write([]byte("identity-oauth-reauthentication-callback-input-v1\x00"))
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(wire))))
	_, _ = mac.Write(wire)
	if err := p.request.Input.Use(ctx, func(_ context.Context, code, state []byte) error {
		if !bytes.Equal(state, []byte(p.flow.binding.State)) {
			return identity.ForbiddenError{}
		}
		for _, v := range [][]byte{code, state} {
			_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(v))))
			_, _ = mac.Write(v)
		}
		return nil
	}); err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, err
	}
	command, err := identity.NewFeatureOAuthReauthenticationCommand(identity.FeatureCommandSpec{Binding: p.binding(), Operation: reauthenticationOperation(), Fields: []identity.FeatureField{{Name: "oauth.reauthentication-input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: mac.Sum(nil)}}}}, p.request.Input, p.request.Session, p.flow.proof)
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, err
	}
	original, err := p.flow.binding.Input.original()
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, err
	}
	spec, _ := original.Bindings()
	return p.service.counters.PrepareCommandCountersWithRetainedKeys(command, risk.Subject{User: string(spec.UserID), Session: spec.SessionID, Network: p.flow.binding.Input.Network}, p.flow.binding.Input.Started, p.flow.binding.Input.CounterVersions)
}

// Callback preserves the existing original reservation/generation protocol.
// Unknown exchanges or commits never cause a second exchange. A committed
// callback returns only original signed proof, never provider/session tokens.
func (s *ReauthenticationService) Callback(ctx context.Context, r ReauthenticationCallbackRequest) (out ReauthenticationResult, err error) {
	defer reauthenticationPanic(&out, &err)
	if !s.ready() || ctx == nil || s.validateCaller(r.TenantID, r.Session, r.CSRFToken, r.Caller, r.Origin, r.Network, "identity.oauth.reauthenticate") != nil {
		return ReauthenticationResult{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	flow, err := s.loadCallback(ctx, r)
	if err != nil {
		return ReauthenticationResult{}, err
	}
	defer flow.destroy()
	p := &reauthenticationPhase{service: s, request: r, flow: flow}
	b := p.binding()
	if err := s.authorize(ctx, r.Caller, flow.loadedAt); err != nil {
		return ReauthenticationResult{}, err
	}
	if flow.erased {
		return s.Recover(ctx, reauthenticationQuery(b), r.Caller)
	}
	command, counter, err := p.callbackCommand(ctx)
	if err != nil {
		return ReauthenticationResult{}, err
	}
	p.original, p.command = command, command
	coordinator, registry, err := s.coordinator(p, false)
	if err != nil {
		return ReauthenticationResult{}, err
	}
	f, life, state := p.registration(), kernel.LifecyclePlan{EventType: "oauth.reauthenticated.v1", AfterVersion: 1}, flow.state
	auditing, err := reauthenticationAudit(ctx, b, reauthenticationOperation(), "proof", "identity.oauth.handle_callback", "protected", flow.binding.Input.Started, s.config.AuditRetentionPolicyVersion)
	if err != nil {
		return ReauthenticationResult{}, err
	}
	p.declaration = kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &f, SubjectType: "proof", CommandCounters: &counter, Capability: &state, Lifecycle: &life, Audits: []kernel.AuditPlan{auditing}}
	plan, err := coordinator.PrepareFeaturePreparationPlan(command, p.declaration)
	if err != nil {
		return ReauthenticationResult{}, err
	}
	result, err := coordinator.ExecutePreparedFeature(ctx, command, plan)
	out = ReauthenticationResult{CommandID: b.CommandID, Outcome: result.Outcome}
	if err != nil {
		return out, err
	}
	if result.Outcome == identity.CommitOutcomeNotCommitted {
		return out, nil
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	record, err := s.Reauthentication(ctx, auth.ProofID(b.RecordID))
	if err != nil {
		return out, err
	}
	out.Proof = record.Proof
	return out, nil
}
func reauthenticationQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *reauthenticationPhase) ValidateOAuthReauthenticationConsumption(c identity.Command, state kernel.CapabilityPlan) error {
	if p == nil || p.service == nil || p.flow.erased || state != p.flow.state || (c != p.original && c != p.command) {
		return identity.ForbiddenError{}
	}
	spec, ok := c.OAuthReauthenticationFeature()
	_, input := c.OAuthReauthenticationInput()
	bearer, present := c.SessionToken()
	proof, valid := c.OAuthReauthenticationCapabilityProof()
	original, err := p.flow.binding.Input.original()
	if !ok || !input || !present || !valid || err != nil || spec.Binding != p.binding() || spec.Operation != reauthenticationOperation() || !p.service.possesses(spec.Binding.TenantID, bearer, p.request.CSRFToken, original) || proof != p.flow.proof {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *reauthenticationPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if err := p.ValidateOAuthReauthenticationConsumption(c, p.flow.state); err != nil {
		return err
	}
	if plan.Feature != nil && !sameRPLinkDeclaration(plan, p.declaration) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *reauthenticationPhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.original {
		return identity.ForbiddenError{}
	}
	return p.ValidateFeatureCommand(c, plan)
}

func (p *reauthenticationPhase) requireFresh(now time.Time) error {
	if p.flow.erased || now.Before(p.flow.loadedAt) || !now.Before(p.flow.loadedAt.Add(20*time.Second)) || now.Before(p.flow.binding.Input.Started) || !now.Before(p.flow.binding.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *reauthenticationPhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.ValidateFeaturePreparation(c, kernel.CommandPlan{}); err != nil {
		return err
	}
	if err := p.service.checkOriginal(ctx, w, p, p.flow.binding.Input, c, p.request.Session, p.request.CSRFToken); err != nil {
		return err
	}
	if err := p.requireTransaction(ctx, w, 1); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.requireFresh(now)
}
func (p *reauthenticationPhase) requireTransaction(ctx context.Context, w kernel.Work, version int) error {
	v := p.flow.binding
	b := v.Input.binding()
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	original, err := v.Input.original()
	if err != nil {
		return err
	}
	spec, _ := original.Bindings()
	rows, err := w.Query(ctx, `SELECT transaction_id FROM `+rpQuotedSchema(p.service.config.Schema)+`.transactions WHERE tenant_id=$1 AND transaction_id=$2 AND origin_command_id=$3 AND operation='identity.oauth.reauthentication-start' AND user_id=$4 AND preauth_id IS NULL AND session_id=$5 AND session_version=$6::numeric AND provider_id=$7 AND configuration_version=$8::numeric AND issuer=$9 AND client_id=$10 AND redirect_uri=$11 AND response_mode='query' AND state_key_version=$12 AND state_digest=$13 AND pkce_key_version=$14 AND pkce_commitment=$15 AND issued_at=$16 AND expires_at=$17 AND version=$18 AND CASE WHEN $18=1 THEN secrets_erased_at IS NULL AND pkce_ciphertext IS NOT NULL AND state_proof_ciphertext IS NOT NULL ELSE secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL END FOR UPDATE`, string(b.TenantID), b.RecordID, id, string(b.UserID), spec.SessionID, spec.Version, v.Input.Provider.ID, v.Input.Provider.Version, v.Input.Provider.Issuer, v.Input.Provider.ClientID, v.Input.Provider.RedirectURI, v.StateKeyVersion, v.StateDigest[:], v.PKCEKeyVersion, v.PKCECommitment[:], v.IssuedAt, v.ExpiresAt, version)
	if err != nil {
		return err
	}
	defer rows.Close()
	var got string
	if !rows.Next() || rows.Scan(&got) != nil || rows.Next() || rows.Err() != nil || got != b.RecordID {
		return identity.ForbiddenError{}
	}
	return nil
}
