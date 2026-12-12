package postgres

import (
	"bytes"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const trustedDeviceCompletionResultField = "session.trusted-device.result"

func trustedDeviceCompletionSessionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// TrustedDeviceCompletionSessionFields freezes one complete canonical session
// projection for native command fingerprinting, without bearer or fresh-factor
// authority. The selected record retains the original password primary and
// device check; it cannot enter TOTP/OTP/recovery mappings. Oversized records
// deny rather than dropping authority, remember or CSRF fields.
func TrustedDeviceCompletionSessionFields(record session.Session) ([]identity.FeatureField, error) {
	if !trustedDeviceCompletionRecord(record) {
		return nil, session.ErrInvalidSessionCommand
	}
	wire, _, err := encodeRecord(record)
	if err != nil || len(wire) > 8192 {
		return nil, session.ErrInvalidSessionCommand
	}
	return []identity.FeatureField{{Name: trustedDeviceCompletionResultField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: wire}}}, nil
}

// TrustedDeviceCompletionSession reconstructs only the exact anonymous native
// trusted-device-use command's canonical session projection. This is historical
// metadata, not primary authentication, device custody or permission to issue.
// Mixed, incomplete, duplicate, noncanonical and foreign session fields deny.
func TrustedDeviceCompletionSession(command identity.Command) (session.Session, error) {
	deny := func() (session.Session, error) { return session.Session{}, session.ErrInvalidSessionCommand }
	p, ok := command.Feature()
	if !ok || p.Operation != trustedDeviceCompletionSessionOperation() || p.Binding.UserID != "" || p.Binding.RecordID != "" || p.Binding.AnonymousFlowID == "" {
		return deny()
	}
	var wire []byte
	for _, field := range p.Fields {
		if !strings.HasPrefix(field.Name, "session.") {
			continue
		}
		if field.Name != trustedDeviceCompletionResultField || field.Value.Kind != identity.FeatureBytes || wire != nil {
			return deny()
		}
		wire = field.Value.Bytes
	}
	if len(wire) == 0 || len(wire) > 8192 {
		return deny()
	}
	record, err := decodeRecord(wire)
	if err != nil || !trustedDeviceCompletionRecord(record) {
		return deny()
	}
	canonical, _, err := encodeRecord(record)
	s, _ := record.Bindings()
	d, _ := record.TrustedDeviceAuthentication().Bindings()
	if err != nil || !bytes.Equal(wire, canonical) || s.TenantID != p.Binding.TenantID || d.CommandID != p.Binding.CommandID {
		return deny()
	}
	return record, nil
}

func trustedDeviceCompletionRecord(record session.Session) bool {
	s, err := record.Bindings()
	if err != nil || s.Authentication.Kind != session.AuthenticationTrustedDevice || s.Version != 1 || s.FamilyVersion != 1 || !s.IssuedAt.Equal(s.LastActivityAt) {
		return false
	}
	_, err = record.TrustedDeviceAuthentication().Bindings()
	return err == nil && record.MFAAuthentication() == (session.MFAAuthentication{})
}
