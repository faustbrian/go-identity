package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// RequireMFAOTPReplacementSessionDisposition independently reads native session
// disposition through the original protected Work. spec is the code-free
// feature projection of that Work's command, not a reconstructed bearer or OTP.
// The opaque evidence must identify the same original full record and command.
// It supplies the actual lifecycle and Apply result, not a callback's verdict.
//
// This checks only session-owned retained state, including deliberate source
// revocation and absence of active siblings. The native OTP owner must separately
// authenticate original custody, enforce unchanged original time bounds and
// recheck every applicable current authority. Success grants no authentication,
// revoked-session lease or fresh proof. No callback, write, transaction or row
// cursor escapes; the caller must abort its Work on every error.
func RequireMFAOTPReplacementSessionDisposition[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, spec identity.FeatureCommandSpec, original session.Session, evidence kernel.OTPReplacementSessionEvidence) error {
	if ctx == nil || nilSessionHandle(q) || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute {
		return identity.InvalidInputError{Field: "mfa_otp_replacement_session"}
	}
	bounded, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	if bounded.Err() != nil {
		return readError(bounded, bounded.Err())
	}
	source, err := MFAOTPReplacementSessionSource(original)
	if err != nil {
		return err
	}
	life, appliedResult, err := evidence.Bindings(spec.Binding, source)
	if err != nil {
		return err
	}
	registration := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	if !mfaOTPReplacementSessionScope(spec.Binding, registration, life) || requireOTPReplacementCommand(spec) != nil {
		return identity.ForbiddenError{}
	}
	retained, err := mfaRecoveryEffectOriginal(spec)
	if err != nil {
		return err
	}
	retainedSource, err := MFAOTPReplacementSessionSource(retained)
	if err != nil || retainedSource != source {
		return identity.ForbiddenError{}
	}
	binding, err := mfaRecoveryEffectSpecBinding(spec, life)
	if err != nil {
		return err
	}
	result, err := readMFARecoverySessionDisposition(bounded, q, pgx.Identifier{c.Schema}.Sanitize(), spec, life, original, source.RecordDigest, binding)
	if err != nil {
		return admissionError(bounded, err)
	}
	if result != appliedResult {
		return identity.ForbiddenError{}
	}
	if bounded.Err() != nil {
		return readError(bounded, bounded.Err())
	}
	return nil
}

func readMFARecoverySessionDisposition[R SessionRows](ctx context.Context, q SessionQueryer[R], schema string, spec identity.FeatureCommandSpec, life kernel.LifecyclePlan, original session.Session, source, binding [32]byte) ([32]byte, error) {
	zero := [32]byte{}
	s, err := original.Bindings()
	if err != nil {
		return zero, err
	}
	b := spec.Binding
	id, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	query := `SELECT d.source_digest,d.revoked_count,d.effects_digest,d.binding_digest,d.result_digest,s.record::text,NOT EXISTS(SELECT 1 FROM ` + schema + `.sessions a WHERE a.tenant_id=d.tenant_id AND a.user_id=d.user_id AND a.state='active') FROM ` + schema + `.mfa_recovery_dispositions d JOIN ` + schema + `.sessions s ON s.tenant_id=d.tenant_id AND s.user_id=d.user_id AND s.session_id=d.source_session_id AND s.version=d.source_session_version AND s.state='revoked' WHERE d.tenant_id=$1 AND d.user_id=$2 AND d.command_id=$3 AND d.purpose=$4 AND d.source_session_id=$5 AND d.source_session_version=$6::numeric AND d.before_factor_version=$7::numeric AND d.after_factor_version=$8::numeric`
	args := []any{string(b.TenantID), string(b.UserID), id, b.OperationID, s.SessionID, strconv.FormatUint(s.Version, 10), strconv.FormatUint(life.BeforeVersion, 10), strconv.FormatUint(life.AfterVersion, 10)}
	want, expiry, encodeErr := encodeRecord(original)
	defer clear(want)
	if b.OperationID == "identity.mfa.otp-verify" && b.SchemaID == "mfa-otp-enrollment-confirm" {
		if encodeErr != nil {
			return zero, identity.UnavailableError{}
		}
		// Terminal OTP checks must not substitute a structurally equal JSON
		// record attached to different physical family, lookup or expiry fields.
		// Other native disposition profiles retain their original SQL unchanged.
		query += ` AND s.family_id=$9 AND s.family_version=$10::numeric AND s.digest_version=$11 AND s.digest=$12 AND s.expires_at=$13`
		args = append(args, s.FamilyID, strconv.FormatUint(s.FamilyVersion, 10), int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], expiry)
	}
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return zero, err
	}
	if nilSessionHandle(rows) {
		return zero, identity.UnavailableError{}
	}
	var sourceRaw, chainRaw, bindingRaw, resultRaw, record []byte
	var count int64
	var noActive bool
	if !rows.Next() {
		err = rows.Err()
		rows.Close()
		if err != nil {
			return zero, err
		}
		return zero, identity.ForbiddenError{}
	}
	err = rows.Scan(&sourceRaw, &count, &chainRaw, &bindingRaw, &resultRaw, &record, &noActive)
	extra := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	defer clear(record)
	if err != nil || extra || rowErr != nil || encodeErr != nil || count < 1 || count > 1024 || len(sourceRaw) != 32 || len(chainRaw) != 32 || len(bindingRaw) != 32 || len(resultRaw) != 32 {
		return zero, identity.UnavailableError{}
	}
	// JSONB text is not the original byte spelling; decode through this owner's
	// canonical record codec before comparing the complete immutable projection.
	decoded, decodeErr := decodeRecord(record)
	if decodeErr != nil {
		return zero, identity.UnavailableError{}
	}
	actual, _, decodeErr := encodeRecord(decoded)
	defer clear(actual)
	if decodeErr != nil || !bytes.Equal(actual, want) || !noActive || !bytes.Equal(sourceRaw, source[:]) || !bytes.Equal(bindingRaw, binding[:]) {
		return zero, identity.ForbiddenError{}
	}
	result := mfaRecoveryEffectResult(binding, source, [32]byte(chainRaw), uint32(count), life.BeforeVersion, life.AfterVersion)
	if !bytes.Equal(resultRaw, result[:]) {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}
