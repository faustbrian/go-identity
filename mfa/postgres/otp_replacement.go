package mfapostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// OTPReplacementPrimarySource restores the actual active-session snapshot of
// a committed factor-update parent, never a password-enable snapshot. MFA must
// authenticate the original envelope and lineage before calling these methods.
// Restoration grants no delivery/activation authority or renewed freshness.
type OTPReplacementPrimarySource interface {
	RestoreReplacementForOTPSend(context.Context, mfa.OtpSendRequest, identity.CommandID, []byte, time.Time) (TOTPReplacementPrimary, error)
	RestoreReplacementForOTPConfirmation(context.Context, mfa.OtpVerifyRequest, []byte, time.Time) (TOTPReplacementPrimary, error)
}

// OTPReplacementContinuationConfig selects existing management, native primary
// and session-effect owners. The successor uses the predecessor's exact verified
// email identifier. Replacing the account's email is a different operation.
type OTPReplacementContinuationConfig struct {
	Management *FactorUpdateService
	Primary    OTPReplacementPrimarySource
	Sessions   RecoveryRegenerationSessionEffects
}

// Format keeps borrowed authentication and session owners out of diagnostics.
func (OTPReplacementContinuationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.OTPReplacementContinuationConfig(redacted)"))
}

// MarshalJSON rejects implicit export of borrowed native custody.
func (OTPReplacementContinuationConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText rejects implicit text/map-key custody export.
func (OTPReplacementContinuationConfig) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue redacts borrowed native owners in structured logs.
func (OTPReplacementContinuationConfig) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.OTPReplacementContinuationConfig(redacted)")
}

func (p *factorUpdatePhase) validOTPReplacementInput(in *factorUpdateInput) bool {
	if p.request.Action != mfa.Replace {
		return in.Replacement == nil && in.OTPReplacement == nil && in.ReplacementUntil == nil && in.ReplacementOrigin == "" && in.ReplacementNetwork == ""
	}
	m := in.Replacement
	if p.state.config.Replacement == nil || m == nil || in.OTPReplacement == nil || in.ReplacementUntil == nil || !in.CreatedAt.Before(*in.ReplacementUntil) || in.ReplacementUntil.After(m.ExpiresAt) || in.Before.ID != mfa.FactorID(in.Record.Original.CredentialID) {
		return false
	}
	id, err := identity.ParseCommandID(m.FactorID)
	if err != nil || id == in.Binding.CommandID || m.FactorID == string(in.Before.ID) {
		return false
	}
	if m.TenantID != in.Binding.TenantID || m.UserID != in.Binding.UserID || m.AuthorityVersion != in.Record.FactorAuthorityVersion {
		return false
	}
	if !m.CreatedAt.Equal(in.CreatedAt) || !m.ExpiresAt.Equal(m.CreatedAt.Add(p.state.shared.config.TTL)) || in.ReplacementOrigin != p.request.Origin || in.ReplacementNetwork != p.request.Network {
		return false
	}
	if in.OTPReplacement.Channel != delivery.ChannelEmail {
		return false
	}
	selection := &mfa.OTPEnrollmentSelection{Channel: in.OTPReplacement.Channel, IdentifierID: in.OTPReplacement.IdentifierID}
	return p.state.shared.validEnrollmentMethod(2, *m, in.OTPReplacement, selection)
}

const otpReplacementRecipientSQL = `SELECT identifier_id FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=2 AND channel='email' AND confirmed_at IS NOT NULL AND row_version=$4::numeric`

func (p *factorUpdatePhase) originalOTPReplacementRecipient(ctx context.Context, m PendingTOTPMetadata) (*PendingOTPMetadata, error) {
	var id identity.IdentifierID
	err := p.state.shared.pool.Raw().QueryRow(ctx, otpReplacementRecipientSQL, string(m.TenantID), string(m.UserID), string(p.request.FactorID), strconv.FormatUint(p.request.ExpectedVersion, 10)).Scan(&id)
	if err != nil {
		return nil, enrollmentReadError(ctx)
	}
	metadata, err := p.state.shared.originalOTPRecipient(ctx, m, &mfa.OTPEnrollmentSelection{Channel: delivery.ChannelEmail, IdentifierID: id})
	if err != nil {
		return nil, err
	}
	return &metadata, nil
}

func (p *factorUpdatePhase) restoreOTPReplacementMaterial(ctx context.Context, generation uint64, out *totpEnrollmentOutput) error {
	if out == nil || p.input.OTPReplacement == nil || out.Schema != 2 || out.Generation != generation || out.RecoveryKeyVersion != p.state.shared.config.RecoveryKeyVersion || !reflect.DeepEqual(out.Meta, *p.input.Replacement) || !reflect.DeepEqual(out.OTP, p.input.OTPReplacement) || len(out.Envelope) != 0 || len(out.Codes) != int(p.state.config.Replacement.RecoveryCodes) || len(out.Digests) != len(out.Codes) {
		return invalidAuthority()
	}
	if _, err := NewPreparedOTPEnrollment(*out.OTP); err != nil {
		return err
	}
	key := p.state.shared.config.recoveryKey()
	defer clear(key[:])
	binding, err := enrollmentRecoveryBinding(out.Meta)
	if err != nil {
		return err
	}
	defer clear(binding)
	seen := make(map[[32]byte]bool, len(out.Codes))
	for i, raw := range out.Codes {
		if len(raw) != 22 {
			return invalidAuthority()
		}
		code, err := auth.NewRecoveryCode(string(raw))
		if err != nil {
			return invalidAuthority()
		}
		digest, err := code.KeyedDigest(key, binding)
		if err != nil || digest != out.Digests[i] || seen[digest] {
			return identity.ForbiddenError{}
		}
		seen[digest] = true
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if p.replacement != nil {
		clearEnrollmentOutput(p.replacement)
	}
	p.replacement = out
	return nil
}

// Initiation preserves active factor authority and all sessions. The existing
// factor proof and new pending factor/recovery set commit in this exact Work.
func (p *factorUpdatePhase) applyOTPReplacement(ctx context.Context, w kernel.Work, c identity.Command, now time.Time) (identity.FeatureReceipt, error) {
	bad := func(err error) (identity.FeatureReceipt, error) { return identity.FeatureReceipt{}, err }
	if p.replacement == nil || p.input.OTPReplacement == nil {
		return bad(invalidAuthority())
	}
	b, m := p.input.Binding, *p.input.OTPReplacement
	prepared, err := NewPreparedOTPEnrollment(m)
	if err != nil {
		return bad(err)
	}
	if err = prepared.checkRecipient(ctx, w); err != nil {
		return bad(err)
	}
	rows, err := w.Query(ctx, `SELECT a.active_factors,f.row_version::text,f.label,f.identifier_id,f.identifier_version::text,f.verification_version::text,
(`+p.otpReplacementProfiles().livePendingCountSQL("$4")+`)
FROM identity_mfa.otp_factors f JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND f.state=2 AND f.channel='email' AND f.confirmed_at IS NOT NULL FOR UPDATE OF f`, string(b.TenantID), string(b.UserID), string(p.targetID()), now)
	if err != nil {
		return bad(err)
	}
	var active int32
	var pending int64
	var version, label, identifier, iv, vv string
	valid := rows.Next() && rows.Scan(&active, &version, &label, &identifier, &iv, &vv, &pending) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !valid {
		return bad(identity.UnavailableError{})
	}
	if active != 1 || pending < 0 || pending >= 8 || version != strconv.FormatUint(p.targetVersion(), 10) || label != p.input.Before.Label || identifier != string(m.IdentifierID) || iv != strconv.FormatUint(m.IdentifierVersion, 10) || vv != strconv.FormatUint(m.VerificationVersion, 10) {
		return bad(identity.ConflictError{})
	}
	if now.Before(m.CreatedAt) || !now.Before(m.ExpiresAt) {
		return bad(identity.ForbiddenError{})
	}
	if _, err = w.Exec(ctx, `UPDATE identity_mfa.recovery_sets s SET state=3,row_version=s.row_version+1 FROM identity_mfa.otp_factors f WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id AND s.factor_id=f.factor_id AND s.factor_method='otp' AND f.tenant_id=$1 AND f.user_id=$2 AND f.replaces_factor_id=$3 AND f.state=1 AND f.enrollment_expires_at<=$4 AND s.state<>3`, string(b.TenantID), string(b.UserID), string(p.targetID()), now); err != nil {
		return bad(err)
	}
	if _, err = w.Exec(ctx, `UPDATE identity_mfa.otp_factors SET state=3,identifier_id=NULL,identifier_version=NULL,verification_version=NULL,label='',row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND replaces_factor_id=$3 AND state=1 AND enrollment_expires_at<=$4`, string(b.TenantID), string(b.UserID), string(p.targetID()), now); err != nil {
		return bad(err)
	}
	n, err := w.Exec(ctx, `UPDATE identity_mfa.otp_factors SET row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=2 AND row_version=$4::numeric`, string(b.TenantID), string(b.UserID), string(p.targetID()), version)
	if err != nil || n != 1 {
		return bad(replacementWriteError(err))
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	n, err = w.Exec(ctx, `INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,replaces_factor_id,replaces_version) VALUES($1,$2,$3,1,1,1,'email',$4,$5::numeric,$6::numeric,$7,'identity.mfa.factor-update',$8,$9,$10,$11::numeric)`, string(b.TenantID), string(b.UserID), m.FactorID, string(m.IdentifierID), strconv.FormatUint(m.IdentifierVersion, 10), strconv.FormatUint(m.VerificationVersion, 10), id, m.CreatedAt, m.ExpiresAt, string(p.targetID()), strconv.FormatUint(p.targetVersion()+1, 10))
	if err != nil || n != 1 {
		return bad(replacementWriteError(err))
	}
	n, err = w.Exec(ctx, `INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,factor_method,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at) VALUES($1,$2,$3,$3,'otp',1,1,1,$4,$5,$6,'identity.mfa.factor-update',$7)`, string(b.TenantID), string(b.UserID), m.FactorID, len(p.replacement.Digests), int64(p.replacement.RecoveryKeyVersion), id, m.CreatedAt)
	if err != nil || n != 1 {
		return bad(replacementWriteError(err))
	}
	for i, digest := range p.replacement.Digests {
		n, err = w.Exec(ctx, `INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest) VALUES($1,$2,$3,$4)`, string(b.TenantID), m.FactorID, i, digest[:])
		if err != nil || n != 1 {
			return bad(replacementWriteError(err))
		}
	}
	n, err = w.Exec(ctx, `UPDATE identity_mfa.otp_factor_verifications SET used_command_id=$4,used_purpose=$5,used_at=$6 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL`, string(b.TenantID), string(b.UserID), string(p.input.Record.Original.Proof.Proof.ID), id, b.OperationID, now)
	if err != nil || n != 1 {
		return bad(replacementWriteError(err))
	}
	n, err = w.Exec(ctx, `INSERT INTO identity_mfa.otp_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_version,after_version,before_authority,after_authority,proof_id,action,replacement_factor_id) VALUES($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8::numeric,$8::numeric,$9,3,$10)`, string(b.TenantID), string(b.UserID), id, b.OperationID, string(p.targetID()), version, strconv.FormatUint(p.targetVersion()+1, 10), strconv.FormatUint(m.AuthorityVersion, 10), string(p.input.Record.Original.Proof.Proof.ID), m.FactorID)
	if err != nil || n != 1 {
		return bad(replacementWriteError(err))
	}
	if err = p.checkOTPReplacement(ctx, w, c); err != nil {
		return bad(err)
	}
	p.result = mfa.FactorProjection{ID: mfa.FactorID(m.FactorID), Method: "otp", State: mfa.FactorPending, CreatedAt: m.CreatedAt, Version: 1}
	p.applied = true
	l := p.lifecycle()
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: l.BeforeVersion, AfterVersion: l.AfterVersion}, nil
}

func (p *factorUpdatePhase) checkOTPReplacement(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.lockProof(ctx, w, true); err != nil {
		return err
	}
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return err
	}
	b, m := p.input.Binding, p.input.OTPReplacement
	if m == nil {
		return invalidAuthority()
	}
	if err := p.state.requireFactor(ctx, w, p, b.UserID, p.input.Record, false); err != nil {
		return err
	}
	rows, err := w.Query(ctx, `SELECT p.row_version::text,p.label,n.row_version::text,n.identifier_id,n.identifier_version::text,n.verification_version::text,s.code_count,(SELECT count(*) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id AND c.consumed_at IS NULL)
FROM identity_mfa.otp_factors p JOIN identity_mfa.otp_factors n ON n.tenant_id=p.tenant_id AND n.user_id=p.user_id AND n.replaces_factor_id=p.factor_id AND n.replaces_version=p.row_version
JOIN identity_mfa.recovery_sets s ON s.tenant_id=n.tenant_id AND s.user_id=n.user_id AND s.factor_id=n.factor_id AND s.set_id=n.factor_id AND s.factor_method='otp'
WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.factor_id=$3 AND p.state=2 AND n.factor_id=$4 AND n.state=1 AND n.created_command_id=$5 AND n.created_purpose='identity.mfa.factor-update' AND s.created_command_id=n.created_command_id AND s.created_purpose=n.created_purpose AND s.state=1 AND s.row_version=1`, string(b.TenantID), string(b.UserID), string(p.targetID()), m.FactorID, mustReplacementCommandBytes(b.CommandID))
	if err != nil {
		return err
	}
	var pv, label, nv, id, iv, vv string
	var count int16
	var actual int64
	ok := rows.Next() && rows.Scan(&pv, &label, &nv, &id, &iv, &vv, &count, &actual) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !ok || pv != strconv.FormatUint(p.targetVersion()+1, 10) || label != p.input.Before.Label || nv != "1" || id != string(m.IdentifierID) || iv != strconv.FormatUint(m.IdentifierVersion, 10) || vv != strconv.FormatUint(m.VerificationVersion, 10) || int(count) != len(p.replacement.Digests) || actual != int64(count) {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.input.Until) || !now.Before(m.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return p.risk.CheckAt(ctx, now)
}

func mustReplacementCommandBytes(id identity.CommandID) []byte {
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(id))
	return raw
}

func (p *factorUpdatePhase) recoverOTPReplacement(ctx context.Context, w kernel.RecoveryWork, b identity.CommandBinding, l kernel.LifecyclePlan) (bool, kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, `SELECT e.action,e.before_version::text,e.after_version::text,e.before_authority::text,e.after_authority::text,v.used_purpose,n.factor_id,n.replaces_factor_id,n.replaces_version::text,s.code_count,(SELECT count(*) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id)
FROM identity_mfa.otp_factor_update_effects e LEFT JOIN identity_mfa.otp_factor_verifications v ON v.tenant_id=e.tenant_id AND v.user_id=e.user_id AND v.proof_id=e.proof_id AND v.used_command_id=e.command_id
LEFT JOIN identity_mfa.otp_factors n ON n.tenant_id=e.tenant_id AND n.user_id=e.user_id AND n.factor_id=e.replacement_factor_id AND n.created_command_id=e.command_id AND n.created_purpose=e.purpose
LEFT JOIN identity_mfa.recovery_sets s ON s.tenant_id=n.tenant_id AND s.user_id=n.user_id AND s.factor_id=n.factor_id AND s.set_id=n.factor_id AND s.factor_method='otp' AND s.created_command_id=e.command_id AND s.created_purpose=e.purpose
WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.command_id=$3 AND e.purpose='identity.mfa.factor-update'`, string(b.TenantID), string(b.UserID), mustReplacementCommandBytes(b.CommandID))
	if err != nil {
		return false, kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, kernel.RecoveryUnknown, rows.Err()
	}
	var action int16
	var before, after, ba, aa string
	var purpose, factor, predecessor, version *string
	var count *int16
	var actual int64
	if rows.Scan(&action, &before, &after, &ba, &aa, &purpose, &factor, &predecessor, &version, &count, &actual) != nil || rows.Next() || rows.Err() != nil {
		return false, kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if action != int16(mfa.Replace) {
		return false, kernel.RecoveryUnknown, nil
	}
	v, err := strconv.ParseUint(ba, 10, 64)
	if err != nil || v == 0 || v == math.MaxUint64 || strconv.FormatUint(v, 10) != ba || l.EventType != "factor.updated.v1" || before != strconv.FormatUint(l.BeforeVersion, 10) || after != strconv.FormatUint(l.AfterVersion, 10) || ba != aa || purpose == nil || *purpose != b.OperationID || factor == nil || predecessor == nil || *factor == *predecessor || version == nil || *version != after || count == nil || *count < 1 || *count > 64 || actual != int64(*count) {
		return true, kernel.RecoveryUnknown, nil
	}
	return true, kernel.RecoveryCommitted, nil
}

// otpReplacementProfiles is the shared selection with OTP storage, which an
// OTP replacement always counts.
func (p *factorUpdatePhase) otpReplacementProfiles() FactorProfiles {
	profiles := p.state.shared.config.Profiles
	profiles.OTP = true
	return profiles
}
