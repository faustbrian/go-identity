package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const adminMFARecoveryIssueChannelFieldName = "admin.mfa.recovery-issue.channel.digest"

// AdminMFARecoveryIssueChannel is one immutable structural selection, not
// approved intent, a recipient route, permission or a recovery capability.
// Its digest is the exact typed mfa.AdminMFARecoveryIssueIntent.Digest output;
// the native MFA owner must map that same intent's Spec tenant/user/kind/ID/
// identifier+verification versions into this selection. The kernel cannot
// derive or authenticate typed MFA intent from a caller-supplied digest.
// There is intentionally no dependency from the kernel onto optional MFA.
type AdminMFARecoveryIssueChannel struct {
	tenant       identity.TenantID
	user         identity.UserID
	intentDigest [32]byte
	identifier   VerifiedIdentifierAdmission
}

// NewAdminMFARecoveryIssueChannel freezes the exact issue intent correlation,
// selected approved identifier and current target-user security epochs. It
// performs no IO or discovery. Anyone can construct a structural selection;
// only the exact original Work guard can establish current verification, and
// separate native authorization must establish independent issue approval.
func NewAdminMFARecoveryIssueChannel(tenant identity.TenantID, user identity.UserID, intentDigest [32]byte, expected VerifiedIdentifierAdmission) (AdminMFARecoveryIssueChannel, error) {
	selected := AdminMFARecoveryIssueChannel{tenant: tenant, user: user, intentDigest: intentDigest, identifier: expected}
	if err := selected.validate(); err != nil {
		return AdminMFARecoveryIssueChannel{}, err
	}
	selected.tenant = identity.TenantID(strings.Clone(string(tenant)))
	selected.user = identity.UserID(strings.Clone(string(user)))
	selected.identifier.IdentifierID = identity.IdentifierID(strings.Clone(string(expected.IdentifierID)))
	return selected, nil
}

func (s AdminMFARecoveryIssueChannel) validate() error {
	for _, value := range []string{string(s.tenant), string(s.user), string(s.identifier.IdentifierID)} {
		if _, err := identity.ParseIdentifierID(value); err != nil {
			return invalidWork()
		}
	}
	i := s.identifier
	if s.intentDigest == ([32]byte{}) || i.Kind != identity.IdentifierEmail && i.Kind != identity.IdentifierPhone ||
		i.IdentifierVersion == 0 || i.VerificationVersion == 0 || i.User.UserAuthorityVersion == 0 ||
		i.User.IdentifierAuthorityVersion == 0 || i.User.CredentialAuthorityVersion == 0 {
		return invalidWork()
	}
	return nil
}

// AdminMFARecoveryIssueChannelField binds the full approved issue-intent digest
// and exact original selection/security epochs into the reserved issue command.
// This domain is independent from reset-channel selection. No address or
// credential is included; digest possession proves neither approval nor delivery.
func AdminMFARecoveryIssueChannelField(selected AdminMFARecoveryIssueChannel) (identity.FeatureField, error) {
	if err := selected.validate(); err != nil {
		return identity.FeatureField{}, err
	}
	wire := append([]byte("identity.admin.mfa-recovery-issue.channel.v1\x00"), selected.intentDigest[:]...)
	i := selected.identifier
	for _, value := range []string{string(selected.tenant), string(selected.user), string(i.Kind), string(i.IdentifierID)} {
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(value)))
		wire = append(wire, value...)
	}
	for _, version := range []uint64{i.IdentifierVersion, i.VerificationVersion, i.User.UserAuthorityVersion, i.User.IdentifierAuthorityVersion, i.User.CredentialAuthorityVersion} {
		wire = binary.BigEndian.AppendUint64(wire, version)
	}
	digest := sha256.Sum256(wire)
	clear(wire)
	return identity.FeatureField{Name: adminMFARecoveryIssueChannelFieldName, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

func adminMFARecoveryIssueChannelCommandMatches(command identity.Command, binding identity.CommandBinding, registration FeatureRegistration, selected AdminMFARecoveryIssueChannel) bool {
	op := adminMFARecoveryIssueOperation()
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if selected.validate() != nil || binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser ||
		binding.TenantID != selected.tenant || binding.UserID != selected.user || binding.RecordID != string(selected.user) || registration != (FeatureRegistration{Contributor: owner, Operation: op}) {
		return false
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != op {
		return false
	}
	expected, err := AdminMFARecoveryIssueChannelField(selected)
	if err != nil {
		return false
	}
	matches := 0
	for _, field := range spec.Fields {
		if field.Name != expected.Name {
			continue
		}
		value := field.Value
		if value.Kind != identity.FeatureBytes || !bytes.Equal(value.Bytes, expected.Value.Bytes) || value.Text != "" ||
			value.Uint64 != 0 || value.Int64 != 0 || value.Bool || value.Time != (time.Time{}) {
			return false
		}
		matches++
	}
	return matches == 1
}

// RequireAdminMFARecoveryIssueChannel admits only the unchanged issue command
// during its exact registered native Apply. It reuses RequireVerifiedIdentifier
// for current active target-user/security epochs followed by exact verified,
// unsuppressed identifier SHARE locks, held through commit/abort. It never
// chooses another identifier or returns its canonical recipient/address.
//
// Follow the coordinator's account/tenant lock order before calling. No new
// audit/lifecycle requirements are inferred here. Native current issue policy,
// independent issue approval, factor/reset authority and separately owned
// capability/delivery phases remain required; reset-channel authority cannot
// substitute for this issuance-only selection. Every live rejection poisons Work.
func RequireAdminMFARecoveryIssueChannel(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command, selected AdminMFARecoveryIssueChannel) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil || !adminMFARecoveryIssueChannelCommandMatches(command, binding, registration, selected) {
		return w.fail(ctx, invalidWork())
	}
	return w.RequireVerifiedIdentifier(ctx, owner, selected.identifier)
}

func (AdminMFARecoveryIssueChannel) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFARecoveryIssueChannel(redacted)"))
}
func (AdminMFARecoveryIssueChannel) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (AdminMFARecoveryIssueChannel) MarshalText() ([]byte, error) { return nil, invalidWork() }
func (AdminMFARecoveryIssueChannel) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFARecoveryIssueChannel(redacted)")
}
