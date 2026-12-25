package mfapostgres

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"time"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// AdminMFARecoveryIssueDeliveryConfig is deployment-owned native composition,
// never a command projection. Restore uses only Issuer, Codec, Profile and
// Delivery: it never renders, signs, selects a recipient or extends a deadline.
type AdminMFARecoveryIssueDeliveryConfig struct {
	Issuer           *issuerpg.Issuer
	Codec            *issuerpg.IssuancePreparationCodec
	Profile          mfa.AdminMFARecoveryCapabilityProfile
	Delivery         *deliverypg.Contributor
	Renderer         *delivery.TemplateRenderer
	Resolver         *capability.KeySet
	Endpoint         string
	AllowedEndpoints []string
	Template         string
	TemplateVersion  uint32
	ProviderVersion  uint64
	Locales          []string
	ScopeKey         [32]byte
	Timeout          time.Duration
}

// AdminMFARecoveryIssueDelivery holds only the existing native preparations.
// It is not approval, reset-commit evidence, a queue receipt or authority to
// execute Work. Zero is invalid; implicit serialization always fails closed.
type AdminMFARecoveryIssueDelivery struct {
	state *adminMFARecoveryIssueDeliveryState
}

type adminMFARecoveryIssueDeliveryState struct {
	native  adminMFARecoveryIssueDelivery
	command identity.Command
	issuer  *issuerpg.Issuer
	owner   *deliverypg.Contributor
}

// PrepareAdminMFARecoveryIssueDelivery is the cross-module custody bridge to
// the original preparer. Invoke only after the coordinator owns first-generation
// reservation and the host established approval, committed reset and recipient
// authority. Journal both encrypted checkpoints in that existing preparation.
// Never invoke this to recover an existing generation.
func PrepareAdminMFARecoveryIssueDelivery(ctx context.Context, command identity.Command, intent mfa.AdminMFARecoveryIssueIntent, original mfa.AdminMFARecoveryCapabilitySpec, recipient kernel.RecipientRecord, generation uint64, c AdminMFARecoveryIssueDeliveryConfig) (AdminMFARecoveryIssueDelivery, error) {
	b, err := adminMFARecoveryIssueDeliveryCommand(command, intent, original)
	if err != nil {
		return AdminMFARecoveryIssueDelivery{}, err
	}
	native, err := prepareAdminMFARecoveryIssueDelivery(ctx, b, intent, original, recipient, generation, adminMFARecoveryIssueDeliveryPreparation{
		issuer: c.Issuer, codec: c.Codec, profile: c.Profile, owner: c.Delivery, renderer: c.Renderer, resolver: c.Resolver,
		endpoint: c.Endpoint, allowedEndpoints: c.AllowedEndpoints, template: c.Template, templateVersion: c.TemplateVersion,
		providerVersion: c.ProviderVersion, locales: c.Locales, scopeKey: c.ScopeKey, timeout: c.Timeout,
	})
	if err != nil {
		return AdminMFARecoveryIssueDelivery{}, err
	}
	return AdminMFARecoveryIssueDelivery{state: &adminMFARecoveryIssueDeliveryState{native: native, command: command, issuer: c.Issuer, owner: c.Delivery}}, nil
}

// RestoreAdminMFARecoveryIssueDelivery authenticates both original checkpoints
// against the unchanged command, retained output generation and mandatory paired
// plans. The coordinator's sealed preparation remains the only durable custody.
// A failure returns no usable prefix. No renderer, signer, SQL or new transaction
// is involved; restore never establishes fresh authorization.
func RestoreAdminMFARecoveryIssueDelivery(ctx context.Context, command identity.Command, intent mfa.AdminMFARecoveryIssueIntent, original mfa.AdminMFARecoveryCapabilitySpec, generation uint64, plan kernel.CommandPlan, issuanceWire, deliveryWire []byte, c AdminMFARecoveryIssueDeliveryConfig) (out AdminMFARecoveryIssueDelivery, err error) {
	if ctx == nil || generation == 0 || c.Issuer == nil || c.Codec == nil || c.Delivery == nil || plan.CapabilityIssuance == nil || plan.Delivery == nil {
		return out, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return out, err
	}
	b, err := adminMFARecoveryIssueDeliveryCommand(command, intent, original)
	if err != nil {
		return out, err
	}
	if c.Issuer.ValidateCapabilityIssuance(b, *plan.CapabilityIssuance) != nil || c.Delivery.ValidateDeliveryPlan(b, *plan.Delivery) != nil {
		return out, invalidAuthority()
	}
	var native adminMFARecoveryIssueDelivery
	native.issuance, err = c.Codec.RestorePreparation(ctx, b, generation, *plan.CapabilityIssuance, issuanceWire)
	if err != nil {
		return out, err
	}
	grants, err := native.issuance.Grants()
	if err != nil || len(grants) != 1 || len(plan.CapabilityIssuance.Grants) != 1 {
		return out, invalidAuthority()
	}
	original.CapabilityID = plan.CapabilityIssuance.Grants[0].CapabilityID
	if c.Profile.Authorize(grants[0], original, time.Now().UTC()) != nil {
		return out, invalidAuthority()
	}
	native.delivery, err = c.Delivery.RestorePreparation(ctx, b, generation, deliveryWire)
	if err != nil {
		return out, err
	}
	declared, err := native.delivery.Plan()
	if err != nil || !reflect.DeepEqual(declared, *plan.Delivery) || !adminMFARecoveryIssueDeliveryPair(b, original.ExpiresAt, *plan.CapabilityIssuance, declared) {
		return out, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return out, err
	}
	native.issuanceWire, native.deliveryWire = bytes.Clone(issuanceWire), bytes.Clone(deliveryWire)
	return AdminMFARecoveryIssueDelivery{state: &adminMFARecoveryIssueDeliveryState{native: native, command: command, issuer: c.Issuer, owner: c.Delivery}}, nil
}

// Plans returns owned safe paired metadata, never token/address/body custody.
func (p AdminMFARecoveryIssueDelivery) Plans() (kernel.CapabilityIssuancePlan, kernel.DeliveryPlan, error) {
	if p.state == nil {
		return kernel.CapabilityIssuancePlan{}, kernel.DeliveryPlan{}, invalidAuthority()
	}
	i, err := p.state.native.issuance.Plan()
	if err != nil {
		return kernel.CapabilityIssuancePlan{}, kernel.DeliveryPlan{}, err
	}
	d, err := p.state.native.delivery.Plan()
	if err != nil {
		return kernel.CapabilityIssuancePlan{}, kernel.DeliveryPlan{}, err
	}
	return i, d, nil
}

// Checkpoints returns copies for the existing coordinator preparation only.
// It creates no additional envelope, journal, generation or recovery authority.
func (p AdminMFARecoveryIssueDelivery) Checkpoints() ([]byte, []byte, error) {
	if p.state == nil || len(p.state.native.issuanceWire) == 0 || len(p.state.native.deliveryWire) == 0 {
		return nil, nil, invalidAuthority()
	}
	return bytes.Clone(p.state.native.issuanceWire), bytes.Clone(p.state.native.deliveryWire), nil
}

// StageAdminMFARecoveryIssueDelivery borrows only the exact registered owner's
// original Apply command. Call after fresh approval/reset/recipient, ordered
// lock and risk checks; every error must abort Work. Both native Stage methods
// use this same Work. There is no commit, dispatch or successor issuance here.
func StageAdminMFARecoveryIssueDelivery(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, plan kernel.CommandPlan, p AdminMFARecoveryIssueDelivery) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registration, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if registration.Operation != adminMFARecoveryIssueActorOperation() || registration.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || p.state == nil || p.state.command != command {
		return invalidAuthority()
	}
	// Retained output generation can precede this retry's reservation generation
	// (Coordinator.executePreparedFeature); do not renew or equate the two.
	actual, _, _, err := w.FeatureCommandIdentity(owner)
	if err != nil || actual != b {
		return invalidAuthority()
	}
	issued, delivered, err := p.Plans()
	if err != nil || plan.CapabilityIssuance == nil || plan.Delivery == nil || !reflect.DeepEqual(issued, *plan.CapabilityIssuance) || !reflect.DeepEqual(delivered, *plan.Delivery) || len(issued.Grants) != 1 || !adminMFARecoveryIssueDeliveryPair(b, issued.Grants[0].ExpiresAt, issued, delivered) {
		return invalidAuthority()
	}
	if p.state.issuer.ValidateCapabilityIssuance(b, issued) != nil || p.state.owner.ValidateDeliveryPlan(b, delivered) != nil {
		return invalidAuthority()
	}
	if err := p.state.issuer.Stage(ctx, w, p.state.native.issuance); err != nil {
		return err
	}
	return p.state.owner.Stage(ctx, w, p.state.native.delivery)
}

func adminMFARecoveryIssueDeliveryCommand(command identity.Command, intent mfa.AdminMFARecoveryIssueIntent, original mfa.AdminMFARecoveryCapabilitySpec) (identity.CommandBinding, error) {
	spec, ok := command.Feature()
	if !ok || spec.Operation != adminMFARecoveryIssueActorOperation() || spec.Binding.ValidateFor(spec.Operation) != nil || intent.Validate() != nil || original.CapabilityID != "" {
		return identity.CommandBinding{}, invalidAuthority()
	}
	b, s := spec.Binding, intent.Spec()
	registration := kernel.FeatureRegistration{Operation: spec.Operation, Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
	if !adminMFARecoveryIssueActorTOTPScopeMatches(command, b, registration, intent, identity.UserID(b.ActorID)) || b.CommandID != original.IssueCommandID || original.TenantID != s.TenantID || original.UserID != s.UserID || original.ResetCommandID != s.ResetCommandID || original.ResetFactorAuthorityVersion != s.ResetFactorAuthorityVersion || original.ResetCascadeID != s.ResetCascadeID || original.ResetCascadeGeneration != s.ResetCascadeGeneration || original.IdentifierKind != s.IdentifierKind || original.IdentifierID != s.IdentifierID || original.IdentifierVersion != s.IdentifierVersion || original.VerificationVersion != s.VerificationVersion {
		return identity.CommandBinding{}, invalidAuthority()
	}
	return b, nil
}

func adminMFARecoveryIssueDeliveryPair(b identity.CommandBinding, expiry time.Time, issuance kernel.CapabilityIssuancePlan, delivered kernel.DeliveryPlan) bool {
	if len(issuance.Grants) != 1 || len(delivered.Intents) != 1 {
		return false
	}
	g, d := issuance.Grants[0], delivered.Intents[0]
	return g.Purpose == mfa.AdminMFARecoveryCapabilityPurpose && g.MaxUses == 1 && g.ExpiresAt.Equal(expiry) && d.EffectIndex == 0 && d.Purpose == b.OperationID && d.SubjectID == string(b.UserID) && d.ExpiresAt.Equal(expiry)
}

func (AdminMFARecoveryIssueDelivery) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.AdminMFARecoveryIssueDelivery(redacted)"))
}
func (AdminMFARecoveryIssueDelivery) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.AdminMFARecoveryIssueDelivery(redacted)")
}
func (AdminMFARecoveryIssueDelivery) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (AdminMFARecoveryIssueDelivery) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (AdminMFARecoveryIssueDeliveryConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.AdminMFARecoveryIssueDeliveryConfig(redacted)"))
}
func (AdminMFARecoveryIssueDeliveryConfig) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.AdminMFARecoveryIssueDeliveryConfig(redacted)")
}
func (AdminMFARecoveryIssueDeliveryConfig) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (AdminMFARecoveryIssueDeliveryConfig) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
