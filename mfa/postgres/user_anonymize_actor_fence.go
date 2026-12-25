package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireUserAnonymizeProofActorTOTP fences the original administrator's
// confirmed TOTP enrollment and factor generation during native password-proof
// issuance for the exact anonymization intent. The password owner must first
// call Work.RequireUserAnonymizeProofTarget after its directory fence, then
// fence the actor's credential and authorization before calling this guard.
// The shared factor guard confirms the already locked actor is active without
// repeating the combined actor/target check. The owner must also check original
// session possession, CSRF and absolute freshness in this Work.
// It grants no permission, renews no proof and changes no MFA state. Propagate
// every error to abort; the coordinator owns all locks through commit/abort.
func RequireUserAnonymizeProofActorTOTP(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, source, original identity.Command, factorID string, expected TOTPSessionFactorState) error {
	if err := validateUserAnonymizeActorTOTP(ctx, factorID, expected); err != nil {
		return err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, source); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil || !userAnonymizeProofActorTOTPScopeMatches(source, original, binding, registration, lifecycle) {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, binding.UserID, factorID, expected)
}

// RequireUserAnonymizeConsumptionActorTOTP fences the same retained factor in
// the borrowed native password-consumption Work. The tenant and human actor
// come only from Work.Intent, never from the target or a caller override. The
// password owner must first call RequireOriginal; Query independently requires
// those original directory, actor/target, credential and authorization fences.
// Call before the proof marker write. No factor, counter or secret is changed;
// no proof is renewed. Every error must abort the owning transaction.
func RequireUserAnonymizeConsumptionActorTOTP(ctx context.Context, w kernel.UserAnonymizePasswordWork, factorID string, expected TOTPSessionFactorState) error {
	if err := validateUserAnonymizeActorTOTP(ctx, factorID, expected); err != nil {
		return err
	}
	intent, _, err := w.Intent()
	if err != nil {
		return err
	}
	binding := intent.Binding
	actor := identity.UserID(binding.ActorID)
	if binding.ActorKind != authorization.SubjectUser || actor == "" || actor == binding.UserID {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func validateUserAnonymizeActorTOTP(ctx context.Context, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return nil
}

func userAnonymizeProofActorTOTPScopeMatches(source, original identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan) bool {
	proof, sourceOK := source.Feature()
	intent, originalOK := original.UserAnonymize()
	digest, err := kernel.UserAnonymizeProofDigest(original)
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.verify", SchemaID: "password-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password.reauthentication", Version: 1}
	if err != nil || !sourceOK || !originalOK || proof.Operation != op || proof.Binding != binding ||
		registration.Operation != op || registration.Contributor != descriptor || lifecycle != (kernel.LifecyclePlan{EventType: "password.verified.v1", AfterVersion: 1}) ||
		binding.ActorKind != authorization.SubjectUser || identity.UserID(binding.ActorID) != binding.UserID ||
		binding.TenantID != intent.Binding.TenantID || binding.ActorID != intent.Binding.ActorID ||
		binding.PolicyVersion != intent.Binding.PolicyVersion || binding.CommandID == intent.Binding.CommandID {
		return false
	}
	// This is the kernel's canonical intent digest, not a feature-local frame.
	// Subject locks were already taken before credential admission; only inspect
	// the frozen signed scope here to preserve the established lock order.
	suffix := "." + base64.RawURLEncoding.EncodeToString(digest[:])
	var action, purpose, audience, anonymizeIntent bool
	for _, field := range proof.Fields {
		switch field.Name {
		case "proof.action":
			action = field.Value.Kind == identity.FeatureText && field.Value.Text == identity.UserAnonymizeOperation
		case "proof.purpose":
			purpose = field.Value.Kind == identity.FeatureText && field.Value.Text == "identity.password.verify"
		case "proof.audience":
			audience = field.Value.Kind == identity.FeatureText && len(field.Value.Text) > len(suffix) && len(field.Value.Text) <= 256 && strings.HasSuffix(field.Value.Text, suffix)
		case "proof.anonymize-intent":
			anonymizeIntent = field.Value.Kind == identity.FeatureBytes && bytes.Equal(field.Value.Bytes, digest[:])
		}
	}
	return action && purpose && audience && anonymizeIntent
}
