package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Bound both encrypted native checkpoints plus the fixed single-effect scope.
// This projection lives inside the existing journal, never a second store.
const maximumAdminMFARecoveryIssueOutput = 256 << 10

type adminMFARecoveryIssueOutputCodec struct {
	crypto    *envelope.Service
	activeKey string
	profile   [32]byte
}

type adminMFARecoveryIssueOutput struct {
	original  mfa.AdminMFARecoveryCapabilitySpec
	recipient kernel.RecipientRecord
	delivery  mfapg.AdminMFARecoveryIssueDelivery
	plan      kernel.CommandPlan
}

// Explicit method-free DTOs are used only within authenticated output. Public
// recipient/capability types deliberately forbid implicit serialization.
type adminMFARecoveryIssueStoredScope mfa.AdminMFARecoveryCapabilitySpec
type adminMFARecoveryIssueStoredQuery kernel.RecipientQuery
type adminMFARecoveryIssueStoredGrant kernel.CapabilityPlan
type adminMFARecoveryIssueStoredRecipient struct {
	Query                                                                        adminMFARecoveryIssueStoredQuery
	Suppressed                                                                   bool
	User                                                                         identity.User
	Identifier                                                                   identity.Identifier
	Verification                                                                 identity.Verification
	UserAuthorityVersion, IdentifierAuthorityVersion, CredentialAuthorityVersion uint64
	ObservedAt                                                                   string
}
type adminMFARecoveryIssueStoredIssuance struct {
	Contributor              kernel.ContributorDescriptor
	Grants                   []adminMFARecoveryIssueStoredGrant
	RegistrationUserID       identity.UserID
	ResetRecipientUserID     identity.UserID
	MagicLinkRecipientUserID identity.UserID
	MagicLinkRecipientClass  kernel.MagicLinkRecipientClass
	MFAContinuationUserID    identity.UserID
}
type adminMFARecoveryIssueStoredOutput struct {
	Schema       uint8
	Original     adminMFARecoveryIssueStoredScope
	Recipient    adminMFARecoveryIssueStoredRecipient
	Issuance     adminMFARecoveryIssueStoredIssuance
	Delivery     kernel.DeliveryPlan
	IssuanceWire []byte
	DeliveryWire []byte
}

func (c adminMFARecoveryIssueOutputCodec) aad(command identity.Command, generation uint64) (envelope.Context, error) {
	spec, ok := command.Feature()
	if !ok || spec.Operation != adminMFARecoveryIssueRegistration().Operation || spec.Binding.ValidateFor(spec.Operation) != nil || generation == 0 || c.profile == ([32]byte{}) {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		Spec       identity.FeatureCommandSpec
		Generation uint64
		Profile    [32]byte
	}{spec, generation, c.profile})
	defer clear(frame)
	if err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-admin-mfa-recovery-issue-output-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (c adminMFARecoveryIssueOutputCodec) seal(ctx context.Context, command identity.Command, generation uint64, intent mfa.AdminMFARecoveryIssueIntent, original mfa.AdminMFARecoveryCapabilitySpec, recipient kernel.RecipientRecord, native mfapg.AdminMFARecoveryIssueDelivery) ([]byte, error) {
	if ctx == nil || c.crypto == nil || c.activeKey == "" {
		return nil, identity.ForbiddenError{}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	aad, err := c.aad(command, generation)
	if err != nil || !adminMFARecoveryIssueOutputScope(command, intent, original, recipient) {
		return nil, identity.ForbiddenError{}
	}
	issuance, delivered, err := native.Plans()
	if err != nil {
		return nil, err
	}
	issuanceWire, deliveryWire, err := native.Checkpoints()
	defer clear(issuanceWire)
	defer clear(deliveryWire)
	if err != nil {
		return nil, err
	}
	stored := adminMFARecoveryIssueStoredOutput{
		Schema: 1, Original: adminMFARecoveryIssueStoredScope(original),
		Recipient: adminMFARecoveryIssueProjectRecipient(recipient),
		Issuance:  adminMFARecoveryIssueProjectIssuance(issuance), Delivery: delivered,
		IssuanceWire: issuanceWire, DeliveryWire: deliveryWire,
	}
	plain, err := json.Marshal(stored)
	defer clear(plain)
	if err != nil || len(plain) > maximumAdminMFARecoveryIssueOutput-4096 {
		return nil, identity.ForbiddenError{}
	}
	sealed, err := c.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.activeKey, Context: aad})
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumAdminMFARecoveryIssueOutput {
		clear(wire)
		return nil, identity.ForbiddenError{}
	}
	return wire, nil
}

// Restore returns no usable prefix. Only the native adapter authenticates both
// original preparations; it never invokes a renderer, signer or fresh selection.
// The final Work still owns current approval/reset/recipient and risk fences.
func (c adminMFARecoveryIssueOutputCodec) restore(ctx context.Context, command identity.Command, generation uint64, intent mfa.AdminMFARecoveryIssueIntent, base kernel.CommandPlan, wire []byte, config mfapg.AdminMFARecoveryIssueDeliveryConfig) (adminMFARecoveryIssueOutput, error) {
	bad := func() (adminMFARecoveryIssueOutput, error) {
		return adminMFARecoveryIssueOutput{}, identity.ForbiddenError{}
	}
	if ctx == nil || c.crypto == nil || len(wire) == 0 || len(wire) > maximumAdminMFARecoveryIssueOutput || !adminMFARecoveryIssueOutputBase(base) {
		return bad()
	}
	if err := ctx.Err(); err != nil {
		return adminMFARecoveryIssueOutput{}, err
	}
	aad, err := c.aad(command, generation)
	if err != nil {
		return bad()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return bad()
	}
	plain, err := c.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		return bad()
	}
	stored, err := adminMFARecoveryIssueDecodeOutput(plain)
	defer clear(stored.IssuanceWire)
	defer clear(stored.DeliveryWire)
	if err != nil {
		return bad()
	}
	original := mfa.AdminMFARecoveryCapabilitySpec(stored.Original)
	recipient, err := adminMFARecoveryIssueRestoreRecipient(stored.Recipient)
	if err != nil || !adminMFARecoveryIssueOutputScope(command, intent, original, recipient) {
		return bad()
	}
	plan, err := adminMFARecoveryIssueOutputPlan(base, stored)
	if err != nil {
		return bad()
	}
	native, err := mfapg.RestoreAdminMFARecoveryIssueDelivery(ctx, command, intent, original, generation, plan, stored.IssuanceWire, stored.DeliveryWire, config)
	if err != nil {
		return bad()
	}
	issued, delivered, err := native.Plans()
	if err != nil || !reflect.DeepEqual(issued, *plan.CapabilityIssuance) || !reflect.DeepEqual(delivered, *plan.Delivery) {
		return bad()
	}
	if err := ctx.Err(); err != nil {
		return adminMFARecoveryIssueOutput{}, err
	}
	return adminMFARecoveryIssueOutput{original: original, recipient: recipient, delivery: native, plan: plan}, nil
}

func adminMFARecoveryIssueOutputBase(base kernel.CommandPlan) bool {
	registration := adminMFARecoveryIssueRegistration()
	if base.Feature == nil || *base.Feature != registration || base.CapabilityIssuance != nil || base.Delivery != nil {
		return false
	}
	// This is the incumbent kernel's closed issue base, not an extensible
	// finisher registry. The kernel still validates the full declaration.
	expected := []kernel.ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1},
		registration.Contributor,
		{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1},
	}
	return reflect.DeepEqual(base.Contributors, expected)
}

// Reconstruct only from an already authenticated frame. Nothing here creates a
// grant, picks a default or validates authority. Native Restore authenticates
// both preparations before the caller can receive this final declaration.
func adminMFARecoveryIssueOutputPlan(base kernel.CommandPlan, stored adminMFARecoveryIssueStoredOutput) (kernel.CommandPlan, error) {
	bad := func() (kernel.CommandPlan, error) { return kernel.CommandPlan{}, identity.ForbiddenError{} }
	if !adminMFARecoveryIssueOutputBase(base) || len(stored.Issuance.Grants) != 1 || len(stored.Delivery.Intents) != 1 {
		return bad()
	}
	s := stored.Issuance
	issuer := kernel.ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1}
	delivery := kernel.ContributorDescriptor{Owner: "identity/delivery/postgres", ContractID: "identity.delivery.effects", Version: 1}
	if s.Contributor != issuer || stored.Delivery.Contributor != delivery || s.RegistrationUserID != "" ||
		s.ResetRecipientUserID != "" || s.MagicLinkRecipientUserID != "" ||
		s.MagicLinkRecipientClass != kernel.MagicLinkRecipientClassUnspecified || s.MFAContinuationUserID != "" {
		return bad()
	}
	issuance := kernel.CapabilityIssuancePlan{Contributor: s.Contributor, Grants: make([]kernel.CapabilityPlan, len(s.Grants)),
		RegistrationUserID: s.RegistrationUserID, ResetRecipientUserID: s.ResetRecipientUserID,
		MagicLinkRecipientUserID: s.MagicLinkRecipientUserID, MagicLinkRecipientClass: s.MagicLinkRecipientClass, MFAContinuationUserID: s.MFAContinuationUserID}
	for i, grant := range s.Grants {
		issuance.Grants[i] = kernel.CapabilityPlan(grant)
	}
	delivered := stored.Delivery
	delivered.Intents = append([]kernel.DeliveryIntentPlan(nil), stored.Delivery.Intents...)
	final := base
	final.Contributors = append(append([]kernel.ContributorDescriptor(nil), base.Contributors...), issuer, delivery)
	final.CapabilityIssuance, final.Delivery = &issuance, &delivered
	return final, nil
}

func adminMFARecoveryIssueDecodeOutput(plain []byte) (adminMFARecoveryIssueStoredOutput, error) {
	var stored adminMFARecoveryIssueStoredOutput
	if len(plain) == 0 || len(plain) > maximumAdminMFARecoveryIssueOutput-4096 {
		return stored, identity.ForbiddenError{}
	}
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&stored) != nil || decoder.Decode(new(any)) != io.EOF {
		return stored, identity.ForbiddenError{}
	}
	canonical, err := json.Marshal(stored)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) || stored.Schema != 1 || len(stored.Issuance.Grants) != 1 || len(stored.Delivery.Intents) != 1 || len(stored.IssuanceWire) == 0 || len(stored.DeliveryWire) == 0 {
		return stored, identity.ForbiddenError{}
	}
	return stored, nil
}

func adminMFARecoveryIssueProjectIssuance(p kernel.CapabilityIssuancePlan) adminMFARecoveryIssueStoredIssuance {
	out := adminMFARecoveryIssueStoredIssuance{Contributor: p.Contributor, RegistrationUserID: p.RegistrationUserID, ResetRecipientUserID: p.ResetRecipientUserID, MagicLinkRecipientUserID: p.MagicLinkRecipientUserID, MagicLinkRecipientClass: p.MagicLinkRecipientClass, MFAContinuationUserID: p.MFAContinuationUserID, Grants: make([]adminMFARecoveryIssueStoredGrant, len(p.Grants))}
	for i, grant := range p.Grants {
		out.Grants[i] = adminMFARecoveryIssueStoredGrant(grant)
	}
	return out
}

func adminMFARecoveryIssueProjectRecipient(r kernel.RecipientRecord) adminMFARecoveryIssueStoredRecipient {
	return adminMFARecoveryIssueStoredRecipient{Query: adminMFARecoveryIssueStoredQuery(r.Query), Suppressed: r.Suppressed, User: r.User, Identifier: r.Identifier, Verification: r.Verification, UserAuthorityVersion: r.UserAuthorityVersion, IdentifierAuthorityVersion: r.IdentifierAuthorityVersion, CredentialAuthorityVersion: r.CredentialAuthorityVersion, ObservedAt: r.ObservedAt.Format(time.RFC3339Nano)}
}

func adminMFARecoveryIssueRestoreRecipient(s adminMFARecoveryIssueStoredRecipient) (kernel.RecipientRecord, error) {
	observed, err := time.Parse(time.RFC3339Nano, s.ObservedAt)
	if err != nil {
		return kernel.RecipientRecord{}, identity.ForbiddenError{}
	}
	r := kernel.RecipientRecord{Query: kernel.RecipientQuery(s.Query), Suppressed: s.Suppressed, User: s.User, Identifier: s.Identifier, Verification: s.Verification, UserAuthorityVersion: s.UserAuthorityVersion, IdentifierAuthorityVersion: s.IdentifierAuthorityVersion, CredentialAuthorityVersion: s.CredentialAuthorityVersion, ObservedAt: observed}
	if r.Validate() != nil || r.Suppressed {
		return kernel.RecipientRecord{}, identity.ForbiddenError{}
	}
	return r, nil
}

func adminMFARecoveryIssueOutputScope(command identity.Command, intent mfa.AdminMFARecoveryIssueIntent, original mfa.AdminMFARecoveryCapabilitySpec, r kernel.RecipientRecord) bool {
	spec, ok := command.Feature()
	if !ok || intent.Validate() != nil || r.Validate() != nil || r.Suppressed || original.CapabilityID != "" {
		return false
	}
	b, s := spec.Binding, intent.Spec()
	if spec.Operation != adminMFARecoveryIssueRegistration().Operation || b.ValidateFor(spec.Operation) != nil || b.ActorID != s.AdministratorID || b.TenantID != s.TenantID || b.UserID != s.UserID || original.IssueCommandID != b.CommandID {
		return false
	}
	actor, err := mfapg.AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		return false
	}
	matched := 0
	for _, field := range spec.Fields {
		if field.Name == actor.Name {
			if !reflect.DeepEqual(field, actor) {
				return false
			}
			matched++
		}
	}
	if matched != 1 || original.TenantID != s.TenantID || original.UserID != s.UserID ||
		original.ResetCommandID != s.ResetCommandID || original.ResetFactorAuthorityVersion != s.ResetFactorAuthorityVersion ||
		original.ResetCascadeID != s.ResetCascadeID || original.ResetCascadeGeneration != s.ResetCascadeGeneration {
		return false
	}
	if original.IdentifierKind != s.IdentifierKind || original.IdentifierID != s.IdentifierID ||
		original.IdentifierVersion != s.IdentifierVersion || original.VerificationVersion != s.VerificationVersion {
		return false
	}
	if r.Query.TenantID != s.TenantID || r.Query.UserID != s.UserID || r.Query.Kind != s.IdentifierKind ||
		r.Query.Eligibility != kernel.RecipientVerified || r.Identifier.ID != s.IdentifierID ||
		r.Identifier.Version != s.IdentifierVersion || r.Verification.Version != s.VerificationVersion {
		return false
	}
	return original.UserAuthorityVersion == r.UserAuthorityVersion &&
		original.IdentifierAuthorityVersion == r.IdentifierAuthorityVersion &&
		original.CredentialAuthorityVersion == r.CredentialAuthorityVersion
}

func (adminMFARecoveryIssueStoredOutput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("adminMFARecoveryIssueStoredOutput(redacted)"))
}
func (adminMFARecoveryIssueStoredOutput) LogValue() slog.Value {
	return slog.StringValue("adminMFARecoveryIssueStoredOutput(redacted)")
}

func (adminMFARecoveryIssueOutput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("adminMFARecoveryIssueOutput(redacted)"))
}
func (adminMFARecoveryIssueOutput) LogValue() slog.Value {
	return slog.StringValue("adminMFARecoveryIssueOutput(redacted)")
}
func (adminMFARecoveryIssueOutput) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (adminMFARecoveryIssueOutput) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (adminMFARecoveryIssueOutputCodec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("adminMFARecoveryIssueOutputCodec(redacted)"))
}
func (adminMFARecoveryIssueOutputCodec) LogValue() slog.Value {
	return slog.StringValue("adminMFARecoveryIssueOutputCodec(redacted)")
}
func (adminMFARecoveryIssueOutputCodec) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (adminMFARecoveryIssueOutputCodec) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
