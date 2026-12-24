package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type reauthenticationExecution struct {
	Record      auth.SignedReauthenticationRecord
	Generation  uint64
	Input       [32]byte
	ReadStarted time.Time
	Ciphertext  [32]byte
}

func (p *reauthenticationPhase) outputAAD(generation uint64) (envelope.Context, error) {
	if generation == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	spec, ok := p.original.OAuthReauthenticationFeature()
	if !ok {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return p.service.aad("callback-output", struct {
		Binding    reauthenticationBinding
		State      rpStoredGrant
		Command    identity.FeatureCommandSpec
		Generation uint64
	}{p.flow.binding, rpStoredGrant(p.flow.state), spec, generation})
}

// Only the coordinator may invoke generation, after durable original-state
// reservation and the acknowledged generation marker. This method performs no
// database mutation, raw transaction, fallback or second code exchange.
func (p *reauthenticationPhase) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if c != p.original || p.flow.erased || p.ValidateFeaturePreparation(c, kernel.CommandPlan{}) != nil {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	var now time.Time
	if err := p.service.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, reauthenticationReadError(ctx)
	}
	now = now.UTC()
	if err := p.requireFresh(now); err != nil {
		return nil, err
	}
	v := p.flow.binding
	b := v.Input.binding()
	vb, err := newRPVerifierBinding(string(b.TenantID), v.Input.Provider, b.RecordID, v.StateDigest, b.OperationID)
	if err != nil {
		return nil, err
	}
	verifier, err := p.service.verifiers.open(ctx, vb, p.flow.pkce, v.IssuedAt, v.ExpiresAt, now)
	if err != nil {
		return nil, err
	}
	defer verifier.Destroy()
	if verifier.Challenge() != v.Challenge {
		return nil, identity.ForbiddenError{}
	}
	provider := p.service.providers[v.Input.Provider.ID]
	if provider == nil {
		return nil, identity.ForbiddenError{}
	}
	input, ok := c.OAuthReauthenticationInput()
	if !ok {
		return nil, identity.ForbiddenError{}
	}
	verified, err := provider.ReauthenticationExchange(ctx, input, verifier, v.Nonce, v.Input.Started, v.ExpiresAt)
	if err != nil {
		var failure *oauth.Error
		if errors.As(err, &failure) && failure.Kind() == oauth.Refused {
			return p.sealReauthenticationRefusal(ctx, c, generation)
		}
		return nil, err
	}
	// The published edge destroyed every received token. It returns only signed
	// identity evidence; no token vault or provider credential is created here.
	authenticated, present := verified.AuthenticationTime()
	account := v.Input.Account
	if !present || verified.ProviderID() != account.Account.Provider || verified.Issuer() != account.Account.Issuer || verified.Subject() != account.Account.Subject || reauthenticatedBeforeStart(authenticated, v.Input.Started) || !verified.EvidenceExpiresAt().After(authenticated) {
		return nil, identity.ForbiddenError{}
	}
	until := v.ExpiresAt
	if verified.EvidenceExpiresAt().Before(until) {
		until = verified.EvidenceExpiresAt()
	}
	original, err := v.Input.original()
	if err != nil {
		return nil, err
	}
	spec, err := original.Bindings()
	if err != nil {
		return nil, err
	}
	credential := account.Credential.Credential
	record, err := p.service.config.SigningKey.sign(auth.SignedReauthenticationRecord{Issuer: p.service.config.Issuer, Environment: p.service.config.Environment, ProofVersion: 1, CredentialID: string(credential.ID), CredentialVersion: credential.Version, Proof: auth.ReauthenticationProof{Proof: auth.Proof{ID: auth.ProofID(p.binding().CommandID), Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.set", Audience: p.service.config.Audience, IssuedAt: authenticated, ExpiresAt: until}, SessionID: spec.SessionID, SessionVersion: spec.Version, Action: "identity.password.set"}})
	if err != nil {
		return nil, err
	}
	if _, err := encodeOAuthReauthenticationRecord(record); err != nil {
		return nil, err
	}
	commandSpec, _ := c.OAuthReauthenticationFeature()
	wire, err := json.Marshal(commandSpec)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(wire)
	clear(wire)
	return p.service.seal(ctx, aad, reauthenticationExecution{Record: record, Generation: generation, Input: digest, ReadStarted: p.flow.loadedAt})
}
func (p *reauthenticationPhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if c != p.original || p.ValidateFeaturePreparation(c, kernel.CommandPlan{}) != nil {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	var execution reauthenticationExecution
	if err := p.service.open(ctx, aad, wire, 65536, &execution); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	spec, _ := c.OAuthReauthenticationFeature()
	frame, err := json.Marshal(spec)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	original, err := p.flow.binding.Input.original()
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	session, _ := original.Bindings()
	r := execution.Record
	credential := p.flow.binding.Input.Account.Credential.Credential
	if execution.Generation != generation || execution.Input != digest || r.Issuer != p.service.config.Issuer || r.Environment != p.service.config.Environment || r.CredentialID != string(credential.ID) || r.CredentialVersion != credential.Version || r.Proof.Proof.ID != auth.ProofID(spec.Binding.CommandID) || r.Proof.Proof.Tenant != string(spec.Binding.TenantID) || r.Proof.Proof.Subject != string(spec.Binding.UserID) || r.Proof.Proof.Audience != p.service.config.Audience || r.Proof.SessionID != session.SessionID || r.Proof.SessionVersion != session.Version || reauthenticatedBeforeStart(r.Proof.Proof.IssuedAt, p.flow.binding.Input.Started) || r.Proof.Proof.ExpiresAt.After(p.flow.binding.ExpiresAt) || execution.ReadStarted.Before(p.flow.binding.Input.Started) {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	if err := p.service.verifyRecord(r); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	execution.Ciphertext = sha256.Sum256(wire)
	p.execution = &execution
	// The final command retains the exact original opaque code, bearer and
	// capability. Signed output stays in encrypted preparation, never feature data.
	p.command = c
	return c, p.declaration, nil
}
func (s *ReauthenticationService) verifyRecord(r auth.SignedReauthenticationRecord) error {
	if _, err := encodeOAuthReauthenticationRecord(r); err != nil {
		return err
	}
	frame, err := r.SigningBytes()
	key := s.config.VerificationKeys[r.KeyID]
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, frame, r.Signature) {
		return auth.ErrInvalidProof
	}
	return nil
}
func (p *reauthenticationPhase) currentCheck(ctx context.Context, w kernel.Work, c identity.Command, version int) error {
	if p.execution == nil || c != p.command {
		return identity.ForbiddenError{}
	}
	if err := p.service.checkOriginal(ctx, w, p, p.flow.binding.Input, c, p.request.Session, p.request.CSRFToken); err != nil {
		return err
	}
	if err := p.requireTransaction(ctx, w, version); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if now.Before(p.execution.ReadStarted) || !now.Before(p.execution.ReadStarted.Add(20*time.Second)) || !now.Before(p.flow.binding.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	// ReadStarted is database time, but the proof's IssuedAt is the provider's
	// authentication time, admitted on the application clock.
	at, err := identity.DeadlineInstant(now, p.execution.Record.Proof.Proof.IssuedAt)
	if err != nil || !at.Before(p.execution.Record.Proof.Proof.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *reauthenticationPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.currentCheck(ctx, w, c, 1); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	digest := sha256.Sum256(wire)
	clear(wire)
	if p.execution.Generation != generation || p.execution.Ciphertext != digest {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	consumed, err := w.OAuthReauthenticationConsumption(p)
	if err != nil || consumed.Plan != p.flow.state || consumed.Command != p.binding() || consumed.Generation == 0 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	payload, err := encodeOAuthReauthenticationRecord(p.execution.Record)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer clear(payload)
	b := p.binding()
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	table := rpQuotedSchema(p.service.config.Schema) + `.reauthentication_records`
	var n int64
	if p.service.config.RetainFirstPasswordOrigin {
		// The exact original RP transaction was admitted above in this Work.
		// Retain its identity, not a second copy of provider or PKCE custody.
		origin := p.flow.binding.Input.binding().RecordID
		n, err = w.Exec(ctx, `INSERT INTO `+table+`(proof_id,tenant_id,user_id,command_id,purpose,record,origin_transaction_id) VALUES($1,$2,$3,$4,'identity.oauth.reauthenticate',$5,$6)`, b.RecordID, string(b.TenantID), string(b.UserID), id, payload, origin)
	} else {
		n, err = w.Exec(ctx, `INSERT INTO `+table+`(proof_id,tenant_id,user_id,command_id,purpose,record) VALUES($1,$2,$3,$4,'identity.oauth.reauthenticate',$5)`, b.RecordID, string(b.TenantID), string(b.UserID), id, payload)
	}
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	if err := p.eraseOriginalTransactionSecrets(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: reauthenticationOperation(), AfterVersion: 1}, nil
}
func (p *reauthenticationPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.currentCheck(ctx, w, c, 2)
}

// Historical recovery reads only immutable native output under canonical Work;
// it never releases PKCE, restores a grant, contacts a provider or renews proof.
func (p *reauthenticationPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, life, err := w.FeatureScope(p)
	if err != nil || f != p.registration() || life != (kernel.LifecyclePlan{EventType: "oauth.reauthenticated.v1", AfterVersion: 1}) || b.RecordID != string(b.CommandID) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	rows, err := w.Query(ctx, `SELECT proof_id,record FROM `+rpQuotedSchema(p.service.config.Schema)+`.reauthentication_records WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3 AND purpose='identity.oauth.reauthenticate'`, string(b.TenantID), string(b.UserID), id)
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
	var proofID string
	var wire []byte
	if rows.Scan(&proofID, &wire) != nil || rows.Next() || rows.Err() != nil || proofID != b.RecordID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	defer clear(wire)
	record, err := decodeOAuthReauthenticationRecord(auth.ProofID(proofID), string(b.TenantID), string(b.UserID), wire)
	if err != nil || p.service.verifyRecord(record) != nil {
		return kernel.RecoveryUnknown, auth.ErrInvalidProof
	}
	return kernel.RecoveryCommitted, nil
}

// Recover authorizes only the original command's historical outcome and signed
// metadata. It accepts no code/state/session secret and cannot restart exchange.
// Returned proof preserves original signed expiry, even when now expired.
func (s *ReauthenticationService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out ReauthenticationResult, err error) {
	defer reauthenticationPanic(&out, &err)
	if !s.ready() || ctx == nil || q.OperationID != "identity.oauth.reauthenticate" || q.RecordID != string(q.CommandID) || q.UserID == "" || q.ActorKind != authorization.SubjectUser || q.ActorID != identity.ActorID(q.UserID) {
		return ReauthenticationResult{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p := &reauthenticationPhase{service: s}
	coordinator, _, err := s.coordinator(p, false)
	if err != nil {
		return ReauthenticationResult{}, err
	}
	receipt, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	result := ReauthenticationResult{CommandID: q.CommandID, Outcome: receipt.Outcome}
	if err != nil {
		return result, err
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return result, nil
	}
	record, err := s.Reauthentication(ctx, auth.ProofID(q.RecordID))
	if err != nil {
		return result, err
	}
	if record.Proof.Proof.Tenant != string(q.TenantID) || record.Proof.Proof.Subject != string(q.UserID) || s.verifyRecord(record) != nil {
		return result, identity.ForbiddenError{}
	}
	result.Proof = record.Proof
	return result, nil
}

// reauthenticatedBeforeStart reports whether a provider authentication time
// precedes the reauthentication start by more than identity.MaximumStampLead.
// Started is database time and the provider stamps auth_time on its own clock,
// so an auth_time within the lead before Started is a fresh reauthentication,
// matching oauth.OIDCProvider.ReauthenticationExchange; an earlier one is not.
func reauthenticatedBeforeStart(authenticated, started time.Time) bool {
	return authenticated.IsZero() || authenticated.Add(identity.MaximumStampLead).Before(started)
}
