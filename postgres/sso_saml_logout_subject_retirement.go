package postgres

import (
	"context"
	"encoding/base64"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SSOSAMLLogoutSubjectRetirementOperation identifies native provider-deletion
// cleanup of an original SAML logout subject. The RecordID is its issuance.
func SSOSAMLLogoutSubjectRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.saml-logout-subject.retire",
		SchemaID: "sso-saml-logout-subject-retirement-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOSAMLLogoutSubjectRevokedRetirementOperation identifies retirement of an
// original SAML logout subject whose session the session owner proves durably
// revoked, by any revocation, inside the retirement Work. The RecordID is its
// issuance. It shares the descriptor and lifecycle of the logout basis.
func SSOSAMLLogoutSubjectRevokedRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.saml-logout-subject.retire-revoked",
		SchemaID: "sso-saml-logout-subject-revoked-retirement-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOSAMLLogoutSubjectExpiredRetirementOperation identifies retirement of an
// original SAML logout subject past its session's absolute expiry on the
// database clock, which the custody owner proves in its write. The RecordID
// is its issuance. It shares the descriptor and lifecycle of the logout basis.
func SSOSAMLLogoutSubjectExpiredRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.saml-logout-subject.retire-expired",
		SchemaID: "sso-saml-logout-subject-expired-retirement-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOSAMLLogoutSubjectRetirementDescriptor identifies the native custody owner.
func SSOSAMLLogoutSubjectRetirementDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.saml-logout-subject-retirement", Version: 1}
}

// SSOSAMLLogoutSubjectRetirementLifecycle records local custody erasure alone.
func SSOSAMLLogoutSubjectRetirementLifecycle() LifecyclePlan {
	return LifecyclePlan{EventType: "sso.saml_logout_subject.retired.v1", AfterVersion: 1}
}

// SSOSAMLLogoutSubjectRevocation identifies the exact original user, session,
// and local logout command, not the administrator of the retirement. The
// native custody owner obtains these values from the original issuance anchor.
type SSOSAMLLogoutSubjectRevocation struct {
	UserID    identity.UserID
	SessionID string
	CommandID identity.CommandID
}

// Fields binds the local receipt proof to the current fenced retirement
// command. Invalid correlation returns no partial fields.
func (r SSOSAMLLogoutSubjectRevocation) Fields() ([]identity.FeatureField, error) {
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil ||
		!queryScopeText(string(r.UserID)) || !queryScopeText(r.SessionID) {
		return nil, invalidPlan()
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	return []identity.FeatureField{
		text("provider.local-logout-command", string(r.CommandID)),
		text("provider.target-session", r.SessionID),
		text("provider.target-user", string(r.UserID)),
	}, nil
}

// RequireSSOSAMLLogoutSubjectLocalRevocation proves the original local logout
// committed inside the exact administrator's subject-retirement Work. It
// neither impersonates the historical user nor grants a command-query or
// recovery capability. The custody owner must establish current deletion
// authority, the original subject anchor, and both hold fences.
func (w Work) RequireSSOSAMLLogoutSubjectLocalRevocation(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, revocation SSOSAMLLogoutSubjectRevocation,
) error {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	issuance, issuanceErr := identity.ParseCommandID(binding.RecordID)
	if err != nil || feature.Operation != SSOSAMLLogoutSubjectRetirementOperation() ||
		feature.Contributor != SSOSAMLLogoutSubjectRetirementDescriptor() || lifecycle != SSOSAMLLogoutSubjectRetirementLifecycle() ||
		w.state.subjectType != "sso_saml_logout_subject" || binding.ActorKind != authorization.SubjectUser ||
		string(binding.ActorID) != string(binding.UserID) || issuanceErr != nil || issuance == binding.CommandID ||
		revocation.CommandID == binding.CommandID || revocation.CommandID == issuance {
		return w.fail(ctx, invalidWork())
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	want, err := revocation.Fields()
	if err != nil {
		return w.fail(ctx, err)
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding {
		return w.fail(ctx, invalidWork())
	}
	for _, field := range want {
		if !slices.ContainsFunc(spec.Fields, func(actual identity.FeatureField) bool { return equalSAMLIDPLogoutField(actual, field) }) {
			return w.fail(ctx, identity.ForbiddenError{})
		}
	}
	return w.requireCommittedSAMLLogout(ctx, binding.TenantID, revocation)
}

func (w Work) requireCommittedSAMLLogout(ctx context.Context, tenant identity.TenantID, revocation SSOSAMLLogoutSubjectRevocation) error {
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(revocation.CommandID))
	rows, err := w.Query(ctx, retainedCommandObservationSQL, key)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return w.fail(ctx, identity.ForbiddenError{})
	}
	var observed commandObservation
	defer func() {
		clear(observed.scope)
		clear(observed.result)
		clear(observed.plan)
		clear(observed.fingerprint)
	}()
	if err := observed.scan(rows.Scan); err != nil {
		return err
	}
	if rows.Next() {
		return w.fail(ctx, identity.UnavailableError{})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// This feature needs no counter/preparation observation. Only a canonical
	// committed terminal result is proof; pending or pruned history cannot pass.
	if observed.state == nil || *observed.state != "committed" {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	op := SSOSAMLLogoutStartOperation()
	query := identity.RecoveryQuery{CommandID: revocation.CommandID, TenantID: tenant, UserID: revocation.UserID,
		ActorID: identity.ActorID(revocation.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: revocation.SessionID}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil {
		return w.fail(ctx, err)
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != op {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}
