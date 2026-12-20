package postgres

import (
	"bytes"
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

func (c *Coordinator) finalizeRequiredPasswordChange(w Work) error {
	if w.state.requiredPasswordChangeIntent == nil {
		return nil
	}
	if !w.state.requiredPasswordChangeApplied || w.state.requiredPasswordChangeFinalized || w.state.featureReceipt == nil {
		return w.fail(w.state.ctx, invalidCredentialReplacement())
	}
	if err := c.runCapabilityExecution(w.state.ctx, w, true); err != nil {
		return err
	}
	w.state.requiredPasswordChangeFinalized = true
	return nil
}

// RequiredPasswordChangeIntent binds the original verified child to the exact
// pending password predecessor. It is passive native mapping, not a proof.
// No current generation, proof fingerprint or primary command may be substituted
// after the original command has been frozen.
type RequiredPasswordChangeIntent struct {
	Replacement                 CredentialReplacementIntent
	Generation                  uint64
	PrimaryCommandID            identity.CommandID
	ScopeDigest, EnvelopeDigest [32]byte
}

// RequiredPasswordChangeContributor is the existing credential replacement
// owner's explicit change-only capability arm. Native execution must verify
// original durable issuance, complete signed scope, current primary authority,
// original consumed browser possession, exclusive expiry and password policy.
// The sole Work consumes its existing one-use capability and clears only this
// exact generation with the password successor. It cannot issue a session.
type RequiredPasswordChangeContributor interface {
	CredentialReplacementContributor
	FeatureCommitContributor
	RequiredPasswordChange(identity.Command) (RequiredPasswordChangeIntent, error)
}

// RequiredPasswordChangePreparationContributor admits the exact original
// three-input custody before acknowledged generation. The same native owner
// later restores its verifier and performs the consuming replacement. This
// adds no transaction, journal or alternate credential authority.
type RequiredPasswordChangePreparationContributor interface {
	RequiredPasswordChangeContributor
	FeatureAdmissionPreparationContributor
	RequiredPasswordChangeInput(identity.Command) (RequiredPasswordChangeIntent, error)
}

func RequiredPasswordChangeFields(s RequiredPasswordChangeIntent) ([]identity.FeatureField, error) {
	fields, err := CredentialReplacementFields(s.Replacement)
	_, primaryErr := identity.ParseCommandID(string(s.PrimaryCommandID))
	if err != nil || primaryErr != nil || s.Generation == 0 || s.Generation > s.Replacement.Credential.Version || s.ScopeDigest == ([32]byte{}) || s.EnvelopeDigest == ([32]byte{}) {
		return nil, invalidCredentialReplacement()
	}
	return append(fields,
		identity.FeatureField{Name: "required-change.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Generation}},
		identity.FeatureField{Name: "required-change.primary", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.PrimaryCommandID)}},
		identity.FeatureField{Name: "required-change.scope", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte(nil), s.ScopeDigest[:]...)}},
		identity.FeatureField{Name: "required-change.envelope", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte(nil), s.EnvelopeDigest[:]...)}}), nil
}

func requiredPasswordChangeCommand(owner CredentialReplacementContributor, c identity.Command, p CommandPlan, i CredentialReplacementIntent) (RequiredPasswordChangeIntent, error) {
	native, ok := owner.(RequiredPasswordChangeContributor)
	s, metadata := c.RequiredPasswordChangeFeature()
	if !ok || !metadata || s.Operation != identity.RequiredPasswordChangeOperation() || !validRequiredPasswordChangePlan(s.Binding, p) {
		return RequiredPasswordChangeIntent{}, invalidCredentialReplacement()
	}
	intent, err := native.RequiredPasswordChange(c)
	if err != nil {
		return RequiredPasswordChangeIntent{}, err
	}
	if err := validateRequiredPasswordChangeFields(s, p, intent, i); err != nil {
		return RequiredPasswordChangeIntent{}, err
	}
	return intent, nil
}

func validateRequiredPasswordChangeFields(s identity.FeatureCommandSpec, p CommandPlan, intent RequiredPasswordChangeIntent, i CredentialReplacementIntent) error {
	fields, fieldErr := RequiredPasswordChangeFields(intent)
	if fieldErr != nil || intent.Replacement != i || intent.PrimaryCommandID == s.Binding.CommandID || p.Capability == nil || intent.EnvelopeDigest != p.Capability.ProofFingerprint {
		return invalidCredentialReplacement()
	}
	count := 0
	for _, field := range s.Fields {
		if !strings.HasPrefix(field.Name, "credential.") && !strings.HasPrefix(field.Name, "required-change.") {
			continue
		}
		count++
		matched := false
		for _, expected := range fields {
			a, b := field.Value, expected.Value
			if field.Name == expected.Name && a.Kind == b.Kind && a.Text == b.Text && a.Uint64 == b.Uint64 && a.Int64 == b.Int64 && a.Bool == b.Bool && a.Time == b.Time && bytes.Equal(a.Bytes, b.Bytes) {
				matched = true
				break
			}
		}
		if !matched {
			return invalidCredentialReplacement()
		}
	}
	if count != len(fields) {
		return invalidCredentialReplacement()
	}
	return nil
}

func admitRequiredPasswordChangeInput(ctx context.Context, w Work, command identity.Command, plan *admittedKernelPlan) error {
	s, input := command.RequiredPasswordChangeInputFeature()
	if !input {
		return nil
	}
	if plan == nil || plan.feature == nil || s.Operation != identity.RequiredPasswordChangeOperation() || s.Operation != plan.feature.Operation || s.Binding != plan.binding {
		return w.fail(ctx, invalidCredentialReplacement())
	}
	i, err := decodeCredentialReplacement(s)
	if err != nil {
		return w.fail(ctx, err)
	}
	var repository *Repository
	var owner RequiredPasswordChangePreparationContributor
	for _, entry := range plan.contributors {
		if entry.descriptor.Owner == "identity/postgres" {
			repository, _ = entry.contributor.(*Repository)
		}
		if entry.descriptor == plan.feature.Contributor {
			owner, _ = entry.contributor.(RequiredPasswordChangePreparationContributor)
		}
	}
	if repository == nil || owner == nil {
		return w.fail(ctx, invalidCredentialReplacement())
	}
	intent, err := owner.RequiredPasswordChangeInput(command)
	if err != nil {
		return w.fail(ctx, err)
	}
	if err := validateRequiredPasswordChangeFields(s, plan.snapshot(), intent, i); err != nil {
		return w.fail(ctx, err)
	}
	return lockCredentialReplacementProfile(ctx, w, repository, i, nil, intent.Generation)
}
