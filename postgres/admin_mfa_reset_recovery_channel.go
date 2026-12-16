package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const adminMFAResetRecoveryChannelFieldName = "admin.mfa.reset.recovery-channel.digest"

// AdminMFAResetRecoveryChannel is an immutable structural selection of one
// original verified email or phone identifier. Zero denies. It carries neither
// an address nor authentication, approval or delivery authority. Trusted native
// composition selects the original identifier/epochs before command reservation;
// no request address, newest-identifier discovery or fallback is supported.
type AdminMFAResetRecoveryChannel struct {
	tenant     identity.TenantID
	user       identity.UserID
	identifier VerifiedIdentifierAdmission
}

// NewAdminMFAResetRecoveryChannel validates and freezes an explicit supported
// channel and exact original tenant/target/identifier/security epochs. It makes
// no IO or claim that the identifier is currently verified. The exact native
// Work guard below must establish that fact before protected reset mutation.
func NewAdminMFAResetRecoveryChannel(tenant identity.TenantID, user identity.UserID, expected VerifiedIdentifierAdmission) (AdminMFAResetRecoveryChannel, error) {
	selected := AdminMFAResetRecoveryChannel{tenant: tenant, user: user, identifier: expected}
	if err := selected.validate(); err != nil {
		return AdminMFAResetRecoveryChannel{}, err
	}
	selected.tenant = identity.TenantID(strings.Clone(string(tenant)))
	selected.user = identity.UserID(strings.Clone(string(user)))
	selected.identifier.IdentifierID = identity.IdentifierID(strings.Clone(string(expected.IdentifierID)))
	return selected, nil
}

func (s AdminMFAResetRecoveryChannel) validate() error {
	for _, value := range []string{string(s.tenant), string(s.user), string(s.identifier.IdentifierID)} {
		if _, err := identity.ParseIdentifierID(value); err != nil {
			return invalidWork()
		}
	}
	i := s.identifier
	if i.Kind != identity.IdentifierEmail && i.Kind != identity.IdentifierPhone || i.IdentifierVersion == 0 || i.VerificationVersion == 0 || i.User.UserAuthorityVersion == 0 || i.User.IdentifierAuthorityVersion == 0 || i.User.CredentialAuthorityVersion == 0 {
		return invalidWork()
	}
	return nil
}

// AdminMFAResetRecoveryChannelField binds the selected original channel into
// the native reset command without exporting an address or reusable credential.
// This field is composition state, not an addition to the public approved reset
// intent or an approval proof. Its exact bytes must enter the reserved command.
func AdminMFAResetRecoveryChannelField(expected AdminMFAResetRecoveryChannel) (identity.FeatureField, error) {
	if err := expected.validate(); err != nil {
		return identity.FeatureField{}, err
	}
	i := expected.identifier
	frame := []byte("identity.admin.mfa-reset.recovery-channel.v1\x00")
	for _, value := range []string{string(expected.tenant), string(expected.user), string(i.Kind), string(i.IdentifierID)} {
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(value)))
		frame = append(frame, value...)
	}
	for _, version := range []uint64{i.IdentifierVersion, i.VerificationVersion, i.User.UserAuthorityVersion, i.User.IdentifierAuthorityVersion, i.User.CredentialAuthorityVersion} {
		frame = binary.BigEndian.AppendUint64(frame, version)
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	return identity.FeatureField{Name: adminMFAResetRecoveryChannelFieldName, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

func adminMFAResetRecoveryChannelOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func adminMFAResetRecoveryChannelCommandMatches(command identity.Command, binding identity.CommandBinding, registration FeatureRegistration, lifecycle LifecyclePlan, expected AdminMFAResetRecoveryChannel) bool {
	op := adminMFAResetRecoveryChannelOperation()
	if expected.validate() != nil || binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser || binding.TenantID != expected.tenant || binding.UserID != expected.user || binding.RecordID != string(expected.user) || registration != (FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}) || lifecycle.EventType != "factor.reset.v1" || lifecycle.EventIndex != 0 || lifecycle.BeforeVersion == 0 || lifecycle.BeforeVersion == math.MaxUint64 || lifecycle.AfterVersion != lifecycle.BeforeVersion+1 {
		return false
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != op {
		return false
	}
	want, err := AdminMFAResetRecoveryChannelField(expected)
	if err != nil {
		return false
	}
	matches := 0
	for _, field := range spec.Fields {
		if field.Name != adminMFAResetRecoveryChannelFieldName {
			continue
		}
		v := field.Value
		if v.Kind != identity.FeatureBytes || !bytes.Equal(v.Bytes, want.Value.Bytes) || v.Text != "" || v.Uint64 != 0 || v.Int64 != 0 || v.Bool || v.Time != (time.Time{}) {
			return false
		}
		matches++
	}
	return matches == 1
}

// RequireAdminMFAResetRecoveryChannel establishes the exact original selection
// is still a current active user's unsuppressed verified email/phone identifier
// during the exact reset contributor's original Work invocation. Every live
// rejection poisons Work even when ignored. It authenticates neither admin nor
// approval and must not be used as password-reset or delivery authority.
//
// Existing RequireVerifiedIdentifier owns the user-before-identifier SHARE
// locks and all current status/security/verification comparisons. Keep those
// locks through commit, following the coordinator's account/tenant lock order.
// This does not discover a substitute, return an address, revoke anything or
// issue a capability/notification/session. Separate recovery issuance may use
// its own approved verified channel only after a reset generation commits.
func RequireAdminMFAResetRecoveryChannel(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command, expected AdminMFAResetRecoveryChannel) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil || !adminMFAResetRecoveryChannelCommandMatches(command, binding, registration, lifecycle, expected) {
		return w.fail(ctx, invalidWork())
	}
	return w.RequireVerifiedIdentifier(ctx, owner, expected.identifier)
}

// Format/logging/export never traverse original selection correlations.
func (AdminMFAResetRecoveryChannel) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFAResetRecoveryChannel(redacted)"))
}
func (AdminMFAResetRecoveryChannel) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (AdminMFAResetRecoveryChannel) MarshalText() ([]byte, error) { return nil, invalidWork() }
func (AdminMFAResetRecoveryChannel) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFAResetRecoveryChannel(redacted)")
}
