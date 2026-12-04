package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizeProofDigest returns the protocol-v1 intent binding for the
// distinct-admin password-verification profile. It is not a signature, a
// credential, or evidence that the underlying authority or versions are
// current. Both issuance and consumption must use the exact typed command.
func UserAnonymizeProofDigest(command identity.Command) ([32]byte, error) {
	s, ok := command.UserAnonymize()
	if !ok || identity.UserID(s.Binding.ActorID) == s.Binding.UserID {
		return [32]byte{}, identity.InvalidInputError{Field: "user_anonymize_proof_intent"}
	}
	b := s.Binding
	// This explicit ordered frame must remain stable across Go struct edits.
	frame, err := json.Marshal([]any{
		"identity.user.anonymize.password-intent.v1", b.CommandID, b.TenantID, b.UserID, b.ActorID, b.ActorKind,
		b.OperationID, b.PolicyID, b.PolicyVersion, b.SchemaID, b.SchemaVersion, b.CorrelationID,
		s.ExpectedUserVersion, s.ExpectedAuthorityVersion, s.ExpectedPrivacyEpoch, s.ExpectedLegalHoldVersion,
		s.RetentionPolicyVersion, s.Reason, s.ConsumerManifestSHA256,
	})
	if err != nil {
		return [32]byte{}, identity.UnavailableError{}
	}
	return sha256.Sum256(frame), nil
}

// RequireUserAnonymizeProofTarget is an apply-only fence for the exact native
// password verifier. It checks the signed proof's typed intent binding, then
// locks its actor and target rows in canonical order, before either row's
// credential checks. The lock lasts through the password proof commit. It
// grants no authority to issue or consume a proof and does not change either
// user. Call after the original directory fence; use still requires its own
// atomic authority and target version checks.
func (w Work) RequireUserAnonymizeProofTarget(ctx context.Context, owner FeatureExecutionContributor, source, target identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, source); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	proof, sourceOK := source.Feature()
	intent, targetOK := target.UserAnonymize()
	digest, digestErr := UserAnonymizeProofDigest(target)
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.verify", SchemaID: "password-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password.reauthentication", Version: 1}
	if err != nil || digestErr != nil || !sourceOK || !targetOK || proof.Operation != op || proof.Binding != binding ||
		registration.Operation != op || registration.Contributor != descriptor || lifecycle != (LifecyclePlan{EventType: "password.verified.v1", AfterVersion: 1}) ||
		binding.ActorKind != authorization.SubjectUser || identity.UserID(binding.ActorID) != binding.UserID ||
		binding.TenantID != intent.Binding.TenantID || binding.ActorID != intent.Binding.ActorID ||
		binding.PolicyVersion != intent.Binding.PolicyVersion || binding.CommandID == intent.Binding.CommandID ||
		!matchesUserAnonymizeProofFields(proof.Fields, digest) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return w.lockUserAnonymizeProofSubjects(ctx, intent)
}

func matchesUserAnonymizeProofFields(fields []identity.FeatureField, digest [32]byte) bool {
	suffix := "." + base64.RawURLEncoding.EncodeToString(digest[:])
	var action, purpose, audience, intent bool
	for _, field := range fields {
		switch field.Name {
		case "proof.action":
			action = field.Value.Kind == identity.FeatureText && field.Value.Text == identity.UserAnonymizeOperation
		case "proof.purpose":
			purpose = field.Value.Kind == identity.FeatureText && field.Value.Text == "identity.password.verify"
		case "proof.audience":
			audience = field.Value.Kind == identity.FeatureText && len(field.Value.Text) > len(suffix) && len(field.Value.Text) <= 256 && strings.HasSuffix(field.Value.Text, suffix)
		case "proof.anonymize-intent":
			intent = field.Value.Kind == identity.FeatureBytes && bytes.Equal(field.Value.Bytes, digest[:])
		}
	}
	return action && purpose && audience && intent
}

const lockUserAnonymizeProofSubjectsSQL = `SELECT user_id,status,version::text,authority_version::text,privacy_epoch::text,
 legal_hold_version::text,privacy_disposition FROM identity.users
 WHERE tenant_id=$1 AND user_id IN($2,$3) ORDER BY user_id FOR UPDATE`

func (w Work) lockUserAnonymizeProofSubjects(ctx context.Context, s identity.UserAnonymizeCommandSpec) error {
	actor, target := string(s.Binding.ActorID), string(s.Binding.UserID)
	rows, err := w.Query(ctx, lockUserAnonymizeProofSubjectsSQL, string(s.Binding.TenantID), actor, target)
	if err != nil {
		return err
	}
	var actorOK, targetOK bool
	for rows.Next() {
		var user, status, version, authority, privacy, hold, disposition string
		if err := rows.Scan(&user, &status, &version, &authority, &privacy, &hold, &disposition); err != nil {
			rows.Close()
			return w.fail(ctx, err)
		}
		switch user {
		case actor:
			actorOK = status == string(identity.StatusActive) && disposition == "idle"
		case target:
			targetOK = disposition == "idle" && (status == string(identity.StatusActive) || status == string(identity.StatusSuspended) || status == string(identity.StatusBanned)) &&
				version == strconv.FormatUint(s.ExpectedUserVersion, 10) && authority == strconv.FormatUint(s.ExpectedAuthorityVersion, 10) &&
				privacy == strconv.FormatUint(s.ExpectedPrivacyEpoch, 10) && hold == strconv.FormatUint(s.ExpectedLegalHoldVersion, 10)
		default:
			rows.Close()
			return w.fail(ctx, identity.UnavailableError{})
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return w.fail(ctx, err)
	}
	if !actorOK || !targetOK {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return w.usable()
}
