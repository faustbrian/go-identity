package postgres

import (
	"bytes"
	"encoding/binary"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// A private payload version, not a feature-operation schema or durable journal.
// Only an explicitly selecting future native owner may place this declaration
// inside its existing authenticated encrypted custody. These bytes alone prove
// no possession, current identifier/session authority, action Allow or OTP use.
const firstPasswordContinuationPrefix = "identity-otp-first-password-continuation-v1\x00"

// This does not select the live Send/attempt decoders. Preserve complete source
// knowledge through the session owner's closed scalar vocabulary instead of
// copying its OTP/CSRF parser or widening the old password/MFA session record.
func encodeFirstPasswordContinuation(c otp.Continuation) ([]byte, error) {
	b, err := c.Bindings()
	if err != nil {
		return nil, ErrInvalidCommand
	}
	original, action, selected := b.Authorization.OTPFirstPasswordSession()
	if !selected || b.RememberPolicy != (session.RememberPolicy{}) {
		return nil, ErrInvalidCommand
	}
	fields, err := sessionpg.OriginalSessionFields(original)
	if err != nil || len(fields) == 0 || len(fields) > 128 {
		return nil, ErrInvalidCommand
	}
	out := append([]byte(firstPasswordContinuationPrefix), byte(otp.FlowAuthorizationOTPFirstPassword))
	for _, value := range []string{b.Scope.TenantID, string(b.Scope.Purpose), b.Scope.SubjectID, string(b.Scope.Channel), b.Scope.Destination.Value(), b.Scope.ChallengeID, b.Scope.TargetID} {
		out = appendAuthorityText(out, value)
	}
	out = binary.BigEndian.AppendUint64(out, b.Scope.PolicyVersion)
	out = binary.BigEndian.AppendUint64(out, b.Scope.Generation)
	for _, value := range []string{string(action.ActorID), string(action.ActorKind), action.TargetID, action.PolicyID, action.IssuedAt.UTC().Format(time.RFC3339Nano), action.ExpiresAt.UTC().Format(time.RFC3339Nano)} {
		out = appendAuthorityText(out, value)
	}
	out = binary.BigEndian.AppendUint64(out, action.PolicyVersion)
	out = binary.BigEndian.AppendUint32(out, uint32(len(fields)))
	for _, field := range fields {
		out = appendFirstPasswordSourceField(out, field)
		if len(out) > 8192 {
			clear(out)
			return nil, ErrInvalidCommand
		}
	}
	return out, nil
}

func appendFirstPasswordSourceField(out []byte, field identity.FeatureField) []byte {
	out = appendAuthorityText(out, field.Name)
	out = append(out, byte(field.Value.Kind))
	v := field.Value
	switch v.Kind {
	case identity.FeatureText:
		out = appendAuthorityText(out, v.Text)
	case identity.FeatureBytes:
		if v.Bytes == nil {
			return append(out, 0)
		}
		out = append(out, 1)
		out = binary.BigEndian.AppendUint32(out, uint32(len(v.Bytes)))
		out = append(out, v.Bytes...)
	case identity.FeatureUint64:
		out = binary.BigEndian.AppendUint64(out, v.Uint64)
	case identity.FeatureInt64:
		out = binary.BigEndian.AppendUint64(out, uint64(v.Int64))
	case identity.FeatureBool:
		value := byte(0)
		if v.Bool {
			value = 1
		}
		out = append(out, value)
	case identity.FeatureTime:
		out = appendAuthorityText(out, v.Time.UTC().Format(time.RFC3339Nano))
	}
	return out
}

// Tenant/user are the independently authenticated outer command's original
// namespace, not values adopted from this payload. Canonical encoding is
// required; aliases, unknown fields, duplicates, inactive source data and
// changed scopes deny through the real session/root owners. No clock is read.
func decodeFirstPasswordContinuation(data []byte, tenant identity.TenantID, user identity.UserID) (otp.Continuation, error) {
	bad := func() (otp.Continuation, error) { return otp.Continuation{}, ErrInvalidCommand }
	if len(data) > 8192 || !bytes.HasPrefix(data, []byte(firstPasswordContinuationPrefix)) {
		return bad()
	}
	r := recordReader{data: data[len(firstPasswordContinuationPrefix):], ok: true}
	if otp.FlowAuthorizationKind(r.u8()) != otp.FlowAuthorizationOTPFirstPassword {
		return bad()
	}
	scope := otp.DigestScopeSpec{TenantID: r.text(256), Purpose: otp.Purpose(r.text(32)), SubjectID: r.text(256), Channel: otp.Channel(r.text(5))}
	destination, err := otp.NewDestinationInput(r.text(320))
	if err != nil || scope.TenantID != string(tenant) || scope.SubjectID != string(user) || tenant == "" || user == "" {
		return bad()
	}
	scope.Destination, scope.ChallengeID, scope.TargetID = destination, r.text(256), r.text(256)
	scope.PolicyVersion, scope.Generation = r.u64(), r.u64()
	action := otp.OTPFirstPasswordBinding{ActorID: identity.ActorID(r.text(128)), ActorKind: authorization.SubjectKind(r.text(128)), TargetID: r.text(256), PolicyID: r.text(128)}
	action.IssuedAt, err = readFirstPasswordRecordTime(&r)
	if err != nil {
		return bad()
	}
	action.ExpiresAt, err = readFirstPasswordRecordTime(&r)
	if err != nil {
		return bad()
	}
	action.PolicyVersion = r.u64()
	count := r.u32()
	if !r.ok || count == 0 || count > 128 {
		return bad()
	}
	fields := make([]identity.FeatureField, int(count))
	for i := range fields {
		fields[i], err = readFirstPasswordSourceField(&r)
		if err != nil {
			return bad()
		}
	}
	if !r.ok || len(r.data) != 0 {
		return bad()
	}
	original, err := sessionpg.OriginalSessionFromFields(tenant, user, fields)
	if err != nil {
		return bad()
	}
	flow, err := otp.NewOTPFirstPasswordAuthorization(original, action)
	if err != nil {
		return bad()
	}
	restored, err := otp.NewContinuation(scope, flow, session.RememberPolicy{})
	if err != nil {
		return bad()
	}
	canonical, err := encodeFirstPasswordContinuation(restored)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return bad()
	}
	return restored, nil
}

func readFirstPasswordSourceField(r *recordReader) (identity.FeatureField, error) {
	field := identity.FeatureField{Name: r.text(128), Value: identity.FeatureValue{Kind: identity.FeatureKind(r.u8())}}
	v := &field.Value
	switch v.Kind {
	case identity.FeatureText:
		v.Text = r.text(4096)
	case identity.FeatureBytes:
		switch r.u8() {
		case 0:
		case 1:
			n := r.u32()
			if !r.ok || n > 4096 {
				return identity.FeatureField{}, ErrInvalidCommand
			}
			v.Bytes = make([]byte, int(n))
			copy(v.Bytes, r.take(int(n)))
		default:
			return identity.FeatureField{}, ErrInvalidCommand
		}
	case identity.FeatureUint64:
		v.Uint64 = r.u64()
	case identity.FeatureInt64:
		v.Int64 = int64(r.u64())
	case identity.FeatureBool:
		n := r.u8()
		if n > 1 {
			return identity.FeatureField{}, ErrInvalidCommand
		}
		v.Bool = n == 1
	case identity.FeatureTime:
		var err error
		v.Time, err = readFirstPasswordRecordTime(r)
		if err != nil {
			return identity.FeatureField{}, ErrInvalidCommand
		}
	default:
		return identity.FeatureField{}, ErrInvalidCommand
	}
	if !r.ok {
		return identity.FeatureField{}, ErrInvalidCommand
	}
	return field, nil
}

func readFirstPasswordRecordTime(r *recordReader) (time.Time, error) {
	text := r.text(35)
	at, err := time.Parse(time.RFC3339Nano, text)
	if !r.ok || err != nil || at.UTC().Format(time.RFC3339Nano) != text {
		return time.Time{}, ErrInvalidCommand
	}
	return at, nil
}
