package passwordpostgres

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const privacyExportReauthenticationAction = "identity.privacy-export.request"

// PrivacyExportProofIssuanceConfig explicitly selects the native exact-intent
// privacy export ceremony. Issuer uses the same canonical HTTPS issuer as the
// reauthentication service and must be configured for this exact Audience.
// The issuer and pool belong to the application and outlive active calls.
type PrivacyExportProofIssuanceConfig struct {
	Issuer   *capabilitypg.Issuer
	Audience string
}

func (c PrivacyExportProofIssuanceConfig) target() ReauthenticationTarget {
	return ReauthenticationTarget{Purpose: privacyExportReauthenticationAction, Action: privacyExportReauthenticationAction, Audience: c.Audience}
}

func isPrivacyExportReauthenticationTarget(t ReauthenticationTarget) bool {
	return string(t.Purpose) == privacyExportReauthenticationAction || t.Action == privacyExportReauthenticationAction
}

// PrivacyExportReauthenticationResult distinguishes commit observation from
// original opaque proof handoff. Recovery never reconstructs Proof. Treat
// Proof as secret, transfer it only to the same application-owned export flow,
// and never serialize it into an HTTP response.
type PrivacyExportReauthenticationResult struct {
	CommandID identity.CommandID
	Outcome   identity.CommitOutcome
	Proof     capability.Proof
}

func (PrivacyExportReauthenticationResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED]"))
}

func (PrivacyExportReauthenticationResult) MarshalJSON() ([]byte, error) {
	return nil, password.ErrPasswordWork
}

func (PrivacyExportReauthenticationResult) MarshalText() ([]byte, error) {
	return nil, password.ErrPasswordWork
}

type privacyExportVerification struct {
	intent identity.PrivacyExportRequestCommand
	proof  capability.Proof
}

func (v *privacyExportVerification) discard() {
	_ = v.proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	v.proof = capability.Proof{}
}

// VerifyPrivacyExport compares and rechecks the original password on the
// primary. The selected self-service export intent must be unsigned and
// derived by the application before invocation. Only the original successful
// commit may release the child; no generic reauthentication proof is exposed.
// This bearer path does not accept browser cookies; use the cookie workflow
// when original session custody requires a stored synchronizer.
func (s *ReauthenticationService) VerifyPrivacyExport(ctx context.Context, r ReauthenticationRequest, intent identity.PrivacyExportRequestCommand) (PrivacyExportReauthenticationResult, error) {
	return s.verifyPrivacyExport(ctx, r, intent, nil)
}

func (s *ReauthenticationService) verifyPrivacyExport(ctx context.Context, r ReauthenticationRequest, intent identity.PrivacyExportRequestCommand, csrf *reauthenticationCSRF) (PrivacyExportReauthenticationResult, error) {
	if len(intent.Projections) != len(identity.PrivacyExportContributorsV1()) || intent.Proof.Payload().ID != "" {
		return PrivacyExportReauthenticationResult{}, identity.InvalidInputError{Field: "privacy_export_intent"}
	}
	intent.Projections = slices.Clone(intent.Projections)
	if _, err := identity.PrivacyExportIntentDigest(intent); err != nil {
		return PrivacyExportReauthenticationResult{}, err
	}
	selected := &privacyExportVerification{intent: intent}
	raw, err := s.verifySelected(ctx, r, csrf, selected)
	return PrivacyExportReauthenticationResult{CommandID: raw.CommandID, Outcome: raw.Outcome, Proof: selected.proof}, err
}

func buildPrivacyExportReauthenticationPayload(intent identity.PrivacyExportRequestCommand, record auth.SignedReauthenticationRecord, audience, provisionalID string, now time.Time) (capability.Payload, error) {
	p := record.Proof
	if now.IsZero() || p.Proof.IssuedAt.IsZero() || p.Proof.IssuedAt.After(now) ||
		p.Proof.Method != "password" || p.Proof.Assurance != auth.AssuranceSingleFactor ||
		p.Proof.Purpose != privacyExportReauthenticationAction || p.Action != privacyExportReauthenticationAction || p.Proof.Audience != audience ||
		p.Proof.Tenant != string(intent.Binding.TenantID) || p.Proof.Subject != string(intent.Binding.UserID) ||
		intent.Binding.ActorKind != authorization.SubjectUser || intent.Binding.ActorID != identity.ActorID(intent.Binding.UserID) ||
		p.SessionID != intent.SessionID || p.SessionVersion != intent.SessionVersion {
		return capability.Payload{}, identity.ForbiddenError{}
	}
	issuedAt := now.UTC().Truncate(time.Second)
	expiresAt := p.Proof.ExpiresAt.UTC().Truncate(time.Second)
	if limit := issuedAt.Add(5 * time.Minute); limit.Before(expiresAt) {
		expiresAt = limit
	}
	if !expiresAt.After(now) {
		return capability.Payload{}, identity.ForbiddenError{}
	}
	return identity.BuildPrivacyExportProofPayload(identity.PrivacyExportProofSpec{
		Command: intent, Issuer: record.Issuer, Audience: audience,
		ID: provisionalID, IssuedAt: issuedAt, ExpiresAt: expiresAt,
	})
}

type privacyExportIssuance struct {
	issuer   *capabilitypg.Issuer
	prepared capabilitypg.PreparedIssuance
	plan     kernel.CapabilityIssuancePlan
	intent   [32]byte
	expires  time.Time
	cipher   cipher.AEAD
	sealed   []byte
}

// Native issuer transfer requires synchronous encryption. This single-call
// envelope is never persisted; an unknown outcome discards its sole opener.
func (c PrivacyExportProofIssuanceConfig) prepare(ctx context.Context, origin identity.CommandBinding, intent identity.PrivacyExportRequestCommand, record auth.SignedReauthenticationRecord, now time.Time) (*privacyExportIssuance, error) {
	if origin.CommandID == intent.Binding.CommandID {
		return nil, identity.ForbiddenError{}
	}
	payload, err := buildPrivacyExportReauthenticationPayload(intent, record, c.Audience, string(origin.CommandID), now)
	if err != nil {
		return nil, err
	}
	intentDigest, err := identity.PrivacyExportIntentDigest(intent)
	if err != nil {
		return nil, err
	}
	payload.ID = "" // The native issuer, not either command ID, owns child identity.
	var key [32]byte
	defer clear(key[:])
	rand.Read(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	prepared, err := c.Issuer.Prepare(ctx, origin, []capability.Payload{payload})
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = prepared.TransferForDelivery(context.Background(), 0, func(context.Context, []byte) error { return nil })
	}()
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return nil, password.ErrPasswordWork
	}
	issue := &privacyExportIssuance{issuer: c.Issuer, prepared: prepared, plan: plan, intent: intentDigest, expires: payload.ExpiresAt, cipher: aead}
	if err := prepared.TransferForDelivery(ctx, 0, func(_ context.Context, raw []byte) error {
		issue.sealed = aead.Seal(nil, nil, raw, intentDigest[:])
		return nil
	}); err != nil {
		issue.close()
		return nil, err
	}
	return issue, nil
}

func (p *privacyExportIssuance) close() {
	clear(p.sealed)
	p.sealed = nil
	p.cipher = nil
}

func (p *privacyExportIssuance) take(now time.Time) (capability.Proof, error) {
	if now.IsZero() || !now.Before(p.expires) || p.cipher == nil || len(p.sealed) == 0 {
		return capability.Proof{}, identity.ForbiddenError{}
	}
	defer p.close()
	raw, err := p.cipher.Open(nil, nil, p.sealed, p.intent[:])
	if err != nil {
		return capability.Proof{}, password.ErrPasswordWork
	}
	defer clear(raw)
	return capability.ParseProof(string(raw), capability.DefaultLimits())
}
