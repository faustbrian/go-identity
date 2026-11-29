package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// SSOProviderDeletionSessionOperation revokes an original enterprise session.
// RecordID identifies the target session; UserID and ActorID identify the
// authenticated operator, not the original session owner.
func SSOProviderDeletionSessionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.session-revoke",
		SchemaID: "sso-provider-deletion-session-revocation-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOProviderDeletionSessionDescriptor identifies the native contributor
// responsible for the exact provider tombstone and account linkage fences.
func SSOProviderDeletionSessionDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-session-revocation", Version: 1}
}

// SSOProviderDeletionSession carries an original issuance and durable snapshot
// from the session owner's primary. It conveys no authentication or provider
// authority. Its zero value is invalid.
type SSOProviderDeletionSession struct {
	repository   *Repository
	issuance     identity.CommandID
	purpose      string
	protocol     string
	stored       StoredSession
	recordDigest [sha256.Size]byte
}

// Format prevents disclosure of the target and its record commitment.
func (SSOProviderDeletionSession) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.SSOProviderDeletionSession(redacted)")
}

// MarshalJSON rejects export of this protected storage snapshot.
func (SSOProviderDeletionSession) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Bindings returns the structural session, originating enterprise protocol and
// durable revocation flag. The caller must establish the provider and cascade.
func (t SSOProviderDeletionSession) Bindings() (session.SessionSpec, string, bool, error) {
	if t.repository == nil || t.recordDigest == ([sha256.Size]byte{}) {
		return session.SessionSpec{}, "", false, session.ErrInvalidSessionCommand
	}
	s, err := t.stored.Session.Bindings()
	return s, t.protocol, t.stored.Revoked, err
}

// Fields binds the original issuance and target snapshot to the protected
// command without including the encoded session or its bearer.
func (t SSOProviderDeletionSession) Fields() ([]identity.FeatureField, error) {
	s, _, _, err := t.Bindings()
	if err != nil {
		return nil, err
	}
	return []identity.FeatureField{
		{Name: "session.issuance-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(t.issuance)}},
		{Name: "session.target-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.UserID)}},
		{Name: "session.target-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Version}},
		{Name: "session.target-record-sha256", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Clone(t.recordDigest[:])}},
	}, nil
}

// ObserveSSOProviderDeletionSession reads the original enterprise issuance and
// exact durable session. Revoked rows remain visible for receipt-only replay.
// It does not require the original user's bearer, freshness or membership.
func (r *Repository) ObserveSSOProviderDeletionSession(ctx context.Context, tenant identity.TenantID, issuance identity.CommandID) (SSOProviderDeletionSession, error) {
	var zero SSOProviderDeletionSession
	if r == nil || r.pool == nil || ctx == nil || !scopeID(string(tenant)) {
		return zero, session.ErrInvalidSessionCommand
	}
	raw, err := providerDeletionIssuanceBytes(issuance)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	var purpose, user, id, family string
	query := providerDeletionIssuanceSelect(r.schema)
	if err = r.pool.Raw().QueryRow(ctx, query, string(tenant), raw).Scan(&purpose, &user, &id, &family); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return zero, identity.ForbiddenError{}
		}
		return zero, readError(ctx, err)
	}
	protocol, method := providerDeletionIssuanceProfile(purpose)
	if protocol == "" {
		return zero, identity.ForbiddenError{}
	}
	stored, err := r.Get(ctx, tenant, id)
	if errors.Is(err, ErrRecordAbsent) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, err
	}
	s, err := stored.Session.Bindings()
	if err != nil || s.UserID != identity.UserID(user) || s.TenantID != tenant || s.SessionID != id || s.FamilyID != family ||
		s.Version == math.MaxUint64 || s.Authentication.Kind != session.AuthenticationVerified ||
		s.Authentication.Proof.Method != method || s.Authentication.Proof.Purpose != "session-issue" {
		return zero, identity.ForbiddenError{}
	}
	payload, _, err := encodeRecord(stored.Session)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	defer clear(payload)
	return SSOProviderDeletionSession{repository: r, issuance: issuance, purpose: purpose, protocol: protocol,
		stored: stored, recordDigest: sha256.Sum256(payload)}, nil
}

func providerDeletionIssuanceProfile(purpose string) (protocol, method string) {
	switch purpose {
	case "identity.sso.oidc-callback":
		return "oidc", "sso-oidc"
	case "identity.sso.oauth-callback":
		return "oauth2", "sso-oauth2"
	case "identity.sso.saml-acs", "identity.sso.saml-idp-init":
		return "saml", "sso-saml"
	default:
		return "", ""
	}
}

func providerDeletionIssuanceBytes(issuance identity.CommandID) ([]byte, error) {
	if _, err := identity.ParseCommandID(string(issuance)); err != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	return base64.RawURLEncoding.Strict().DecodeString(string(issuance))
}

func providerDeletionIssuanceSelect(schema string) string {
	return "SELECT purpose,user_id,session_id,family_id FROM " + schema + ".session_issuances WHERE tenant_id=$1 AND command_id=$2"
}

func providerDeletionIssuanceLock(schema string) string {
	return "SELECT command_id FROM " + schema + ".session_issuances" +
		" WHERE tenant_id=$1 AND command_id=$2 AND purpose=$3 AND user_id=$4 AND session_id=$5 AND family_id=$6 FOR SHARE"
}

// ApplySSOProviderDeletionSession revokes the exact durable session and writes
// the existing immutable session journal. Before calling, the SSO participant
// must lock the committed deletion, selected consumer and original provider
// account. The session owner checks the issuance and original record without
// reauthenticating the target or changing its family.
func (r *Repository) ApplySSOProviderDeletionSession(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, target SSOProviderDeletionSession,
) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	s, _, revoked, targetErr := target.Bindings()
	if r == nil || target.repository != r || targetErr != nil || err != nil || revoked ||
		!providerDeletionSessionScope(b, feature, transition, s) || !target.matchesCommand(command, b) {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	// Retain the exact issuance against concurrent pruning until commit.
	raw, _ := providerDeletionIssuanceBytes(target.issuance)
	rows, err := w.Query(ctx, providerDeletionIssuanceLock(r.schema), string(b.TenantID), raw, target.purpose, string(s.UserID), s.SessionID, s.FamilyID)
	if err != nil {
		return zero, err
	}
	var present []byte
	err = readSessionAdmission(rows, &present)
	rows.Close()
	if err != nil {
		return zero, admissionError(ctx, err)
	}
	// Only the session owner's storage projection uses the historical user.
	// The coordinator, operator admission and audit retain their own binding.
	b.UserID = s.UserID
	return r.writeSingleSessionRevocation(ctx, w, b, feature, transition, target.stored.Session)
}

func providerDeletionSessionScope(b identity.CommandBinding, f kernel.FeatureRegistration, transition kernel.LifecyclePlan, s session.SessionSpec) bool {
	return f.Operation == SSOProviderDeletionSessionOperation() && f.Contributor == SSOProviderDeletionSessionDescriptor() &&
		b.ActorKind == authorization.SubjectUser && b.UserID != "" && b.ActorID == identity.ActorID(b.UserID) &&
		b.TenantID == s.TenantID && b.RecordID == s.SessionID && s.Version > 0 && s.Version < math.MaxUint64 &&
		transition == adminRevokeTransition(s.Version)
}

func (t SSOProviderDeletionSession) matchesCommand(command identity.Command, binding identity.CommandBinding) bool {
	spec, ok := command.Feature()
	want, err := t.Fields()
	if !ok || err != nil || spec.Binding != binding || spec.Operation != SSOProviderDeletionSessionOperation() || binding.CommandID == t.issuance {
		return false
	}
	for _, expected := range want {
		found := false
		for _, field := range spec.Fields {
			if field.Name == expected.Name && field.Value.Kind == expected.Value.Kind && field.Value.Text == expected.Value.Text &&
				field.Value.Uint64 == expected.Value.Uint64 && bytes.Equal(field.Value.Bytes, expected.Value.Bytes) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// RecoverSSOProviderDeletionSession reads the exact original journal receipt
// during the coordinator's recovery callback. A revoked target or family is
// not, by itself, evidence that this command committed.
func (r *Repository) RecoverSSOProviderDeletionSession(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor,
	target SSOProviderDeletionSession,
) (kernel.RecoveryStatus, error) {
	b, feature, transition, err := w.FeatureScope(owner)
	s, _, _, targetErr := target.Bindings()
	if r == nil || ctx == nil || target.repository != r || targetErr != nil || err != nil || !providerDeletionSessionScope(b, feature, transition, s) {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	b.UserID = s.UserID
	return r.readSingleSessionRevocationReceipt(ctx, w, b, transition, target.recordDigest[:])
}
