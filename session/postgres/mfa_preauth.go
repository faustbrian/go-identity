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

// RequireMFAConsumedPreAuth fences the unchanged original browser flow already
// consumed by the committed password or magic-link primary. It is read-only: it neither
// reactivates nor consumes that flow again. Only the exact registered native
// TOTP/recovery completion owner, during its bounded preparation or Apply callback, may
// invoke it. Primary must come from verified original child issuance custody,
// never a request field. The native owner must separately compare the submitted
// opaque cookie digest, original origin/callback/Remember and signed child scope.
// This check alone is not browser possession, factor proof or session authority.
// Locks last until the sole coordinator closes Work; propagate every error.
func RequireMFAConsumedPreAuth(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	return requireMFAConsumedPreAuthProfile(ctx, w, owner, command, c, original, primary, consumedPreAuthPrimary)
}

// RequireMFAPasskeyConsumedPreAuth fences only the original browser consumed
// by the committed native passkey primary during protected TOTP completion.
// It does not authenticate an assertion, compare a cookie, consume again or
// issue a session. The exact MFA owner must authenticate original primary and
// child custody and compare the submitted cookie before calling. Propagate any
// error to abort; original expiry and command/fingerprint/generation remain fixed.
func RequireMFAPasskeyConsumedPreAuth(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	return requireMFAConsumedPreAuthProfile(ctx, w, owner, command, c, original, primary, consumedPreAuthPasskey)
}

// RequireMFAOAuthConsumedPreAuth fences only the original identity/oauth
// signin browser that this signin's committed OAuth MFA challenge consumed,
// during protected TOTP completion. primary is that challenge command,
// taken from verified child issuance custody, and the browser's intent is
// identity.oauth.callback. Like RequireMFAConsumedPreAuth
// it authenticates nothing, consumes nothing again and issues nothing.
func RequireMFAOAuthConsumedPreAuth(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	return requireMFAConsumedPreAuthProfile(ctx, w, owner, command, c, original, primary, consumedPreAuthOAuth)
}

// RequireMFAOAuthConsumedPreAuthAttempt applies the OAuth challenge browser
// fence in the counted-TOTP callback, before any shared-budget charge.
func RequireMFAOAuthConsumedPreAuthAttempt(ctx context.Context, w kernel.MFATOTPAttemptWork, owner kernel.MFATOTPAttemptContributor, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	if ctx == nil || owner == nil {
		return identity.InvalidInputError{Field: "session_mfa_preauth"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	command, err := w.NativeCommand(owner)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	if !ok || !cookie || !code || spec.Binding != b.Command || spec.Operation != mfaTOTPCompletionSessionOperation() || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return identity.ForbiddenError{}
	}
	return requireMFAConsumedPreAuthOrigin(ctx, w, w.DatabaseTime, b.Command, c, original, primary, consumedPreAuthOAuth)
}

// consumedPreAuthOrigin selects which committed primary consumed the browser.
type consumedPreAuthOrigin uint8

const (
	consumedPreAuthPrimary consumedPreAuthOrigin = iota
	consumedPreAuthVerification
	consumedPreAuthPasskey
	consumedPreAuthOAuth
)

func requireMFAConsumedPreAuthProfile(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, c Config, original session.PreAuthTransaction, primary identity.CommandID, origin consumedPreAuthOrigin) error {
	if ctx == nil || owner == nil {
		return identity.InvalidInputError{Field: "session_mfa_preauth"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	operation := mfaTOTPCompletionSessionOperation()
	validSubmission := code
	if ok && spec.Operation == mfaRecoveryCompletionSessionOperation() {
		operation = mfaRecoveryCompletionSessionOperation()
		validSubmission = recovery
	} else if ok && spec.Operation == trustedDeviceCompletionSessionOperation() {
		operation = trustedDeviceCompletionSessionOperation()
		// A remembered-device check proves no fresh factor and carries no code.
		validSubmission = !code && !recovery
	}
	if err != nil || !ok || !cookie || !validSubmission || spec.Binding != b || spec.Operation != feature.Operation || feature.Operation != operation || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || transition.EventType != "session.created.v1" || transition.BeforeVersion != 0 || transition.AfterVersion != 0 {
		return identity.ForbiddenError{}
	}
	if !consumedPreAuthOperationAdmitted(origin, operation) {
		return identity.ForbiddenError{}
	}
	return requireMFAConsumedPreAuthOrigin(ctx, w, w.DatabaseTime, b, c, original, primary, origin)
}

// consumedPreAuthOperationAdmitted reports which completion operations a
// consumed browser of each origin may enter. A passkey browser completes only
// TOTP; an OAuth challenge's browser completes TOTP or a recovery code, never
// a remembered device; the other origins enter every completion profile.
func consumedPreAuthOperationAdmitted(origin consumedPreAuthOrigin, operation identity.FeatureOperation) bool {
	switch origin {
	case consumedPreAuthPasskey:
		return operation == mfaTOTPCompletionSessionOperation()
	case consumedPreAuthOAuth:
		return operation == mfaTOTPCompletionSessionOperation() || operation == mfaRecoveryCompletionSessionOperation()
	case consumedPreAuthPrimary, consumedPreAuthVerification:
		return true
	default:
		return false
	}
}

// RequireMFAConsumedPreAuthAttempt applies the same original-browser fence in
// the sealed counted-TOTP callback, before any shared-budget charge. Invalid
// browser possession must not become a factor attempt. The owner separately
// authenticates cookie/scope as documented by RequireMFAConsumedPreAuth; this
// reader cannot consume a child, compare a code, charge a budget or issue a
// session. Zero/foreign/returned callback handles fail closed. The original
// journal and flow remain unchanged on both correct and rejected submissions.
func RequireMFAConsumedPreAuthAttempt(ctx context.Context, w kernel.MFATOTPAttemptWork, owner kernel.MFATOTPAttemptContributor, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	if ctx == nil || owner == nil {
		return identity.InvalidInputError{Field: "session_mfa_preauth"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	command, err := w.NativeCommand(owner)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	if !ok || !cookie || !code || spec.Binding != b.Command || spec.Operation != mfaTOTPCompletionSessionOperation() || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return identity.ForbiddenError{}
	}
	return requireMFAConsumedPreAuth(ctx, w, w.DatabaseTime, b.Command, c, original, primary)
}

// RequireMFAConsumedPreAuthRecoveryAttempt applies the same original-browser
// fence exclusively in the live registered recovery-code denial callback.
// The native owner must first authenticate original cookie and child scope;
// invalid browser possession cannot spend a factor attempt. This read grants
// no comparison, burn, child consumption or session authority. Propagate every
// error so the sole transaction aborts; returned/foreign handles fail closed.
func RequireMFAConsumedPreAuthRecoveryAttempt(ctx context.Context, w kernel.MFARecoveryAttemptWork, owner kernel.MFARecoveryAttemptContributor, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	if ctx == nil || owner == nil {
		return identity.InvalidInputError{Field: "session_mfa_preauth"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	command, err := w.NativeCommand(owner)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.RecoveryCode()
	if !ok || !cookie || !code || spec.Binding != b.Command || spec.Operation != mfaRecoveryCompletionSessionOperation() || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return identity.ForbiddenError{}
	}
	return requireMFAConsumedPreAuth(ctx, w, w.DatabaseTime, b.Command, c, original, primary)
}

// RequireMFAOAuthConsumedPreAuthRecoveryAttempt applies the OAuth challenge
// browser fence in the counted recovery-code callback, before any
// shared-budget charge, as RequireMFAOAuthConsumedPreAuthAttempt does for
// TOTP. It grants no comparison, burn, child consumption or session.
func RequireMFAOAuthConsumedPreAuthRecoveryAttempt(ctx context.Context, w kernel.MFARecoveryAttemptWork, owner kernel.MFARecoveryAttemptContributor, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	if ctx == nil || owner == nil {
		return identity.InvalidInputError{Field: "session_mfa_preauth"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	command, err := w.NativeCommand(owner)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.RecoveryCode()
	if !ok || !cookie || !code || spec.Binding != b.Command || spec.Operation != mfaRecoveryCompletionSessionOperation() || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return identity.ForbiddenError{}
	}
	return requireMFAConsumedPreAuthOrigin(ctx, w, w.DatabaseTime, b.Command, c, original, primary, consumedPreAuthOAuth)
}

// RequireMFAOTPConsumedPreAuth is the read-only original-browser fence used by
// native OTP's distinct MFA continuation arm. Binding and primary must come
// from authenticated original attempt custody, not caller projections. The OTP
// owner separately verifies cookie possession; the MFA owner verifies the signed
// child, subject, factor, policy and shared budget. This reader alone grants no
// authentication, comparison, charge, reservation or permission to issue a
// session. It never reactivates/releases/finalizes the already-consumed primary.
// q borrows the caller's bounded transaction; all rows are closed before return,
// and primary time is sampled there without an injectable clock or renewal.
func RequireMFAOTPConsumedPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], b identity.CommandBinding, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-verify", SchemaID: "mfa-otp-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	if b.OperationID == "identity.mfa.otp-send" {
		op.OperationID, op.SchemaID, op.RecordRequirement = b.OperationID, "mfa-otp-send", identity.FeatureRecordRequired
		if _, err := identity.ParseCommandID(b.RecordID); err != nil {
			return identity.ForbiddenError{}
		}
	}
	if b.ValidateFor(op) != nil || b.UserID != "" || b.AnonymousFlowID == "" {
		return identity.ForbiddenError{}
	}
	clock := func(ctx context.Context) (time.Time, error) {
		rows, err := q.Query(ctx, `SELECT clock_timestamp()`)
		if err != nil {
			return time.Time{}, readError(ctx, err)
		}
		if nilSessionHandle(rows) {
			return time.Time{}, identity.UnavailableError{}
		}
		var now time.Time
		err = readSessionAdmission(rows, &now)
		rows.Close()
		if err != nil {
			return time.Time{}, admissionError(ctx, err)
		}
		return now, ctx.Err()
	}
	return requireMFAConsumedPreAuth(ctx, q, clock, b, c, original, primary)
}

// RequireMFASecurityKeyConsumedPreAuth is the read-only original-browser
// fence for the native security-key MFA continuation arm: assertion options
// and assertion verify. Binding and primary must come from authenticated
// original continuation custody. The security-key owner separately verifies
// cookie possession, the signed child, factor, policy and shared budget.
// This reader alone grants no authentication, charge or session permission,
// and never reactivates, releases or finalizes the consumed primary.
func RequireMFASecurityKeyConsumedPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], b identity.CommandBinding, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-assert-options", SchemaID: "mfa-security-key-assert-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	if b.OperationID == "identity.mfa.security-key-assert-verify" {
		op.OperationID, op.SchemaID = b.OperationID, "mfa-security-key-assert-verify"
	}
	if b.ValidateFor(op) != nil || b.UserID != "" || b.AnonymousFlowID == "" {
		return identity.ForbiddenError{}
	}
	clock := func(ctx context.Context) (time.Time, error) {
		rows, err := q.Query(ctx, `SELECT clock_timestamp()`)
		if err != nil {
			return time.Time{}, readError(ctx, err)
		}
		if nilSessionHandle(rows) {
			return time.Time{}, identity.UnavailableError{}
		}
		var now time.Time
		err = readSessionAdmission(rows, &now)
		rows.Close()
		if err != nil {
			return time.Time{}, admissionError(ctx, err)
		}
		return now, ctx.Err()
	}
	return requireMFAConsumedPreAuth(ctx, q, clock, b, c, original, primary)
}

// All callers use owned bounded native readers; clock callbacks here remain
// private and never replace original primary freshness with caller input.
func requireMFAConsumedPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], databaseTime func(context.Context) (time.Time, error), b identity.CommandBinding, c Config, original session.PreAuthTransaction, primary identity.CommandID) error {
	return requireMFAConsumedPreAuthMode(ctx, q, databaseTime, b, c, original, primary, false)
}

func requireMFAConsumedPreAuthMode[R SessionRows](ctx context.Context, q SessionQueryer[R], databaseTime func(context.Context) (time.Time, error), b identity.CommandBinding, c Config, original session.PreAuthTransaction, primary identity.CommandID, verification bool) error {
	origin := consumedPreAuthPrimary
	if verification {
		origin = consumedPreAuthVerification
	}
	return requireMFAConsumedPreAuthOrigin(ctx, q, databaseTime, b, c, original, primary, origin)
}

func requireMFAConsumedPreAuthOrigin[R SessionRows](ctx context.Context, q SessionQueryer[R], databaseTime func(context.Context) (time.Time, error), b identity.CommandBinding, c Config, original session.PreAuthTransaction, primary identity.CommandID, origin consumedPreAuthOrigin) error {
	if _, err := identity.ParseCommandID(string(primary)); err != nil || primary == b.CommandID {
		return identity.ForbiddenError{}
	}
	bounded, stop, s, canonical, err := preAuthContext(ctx, q, c, original)
	if err != nil {
		return err
	}
	defer stop()
	primaryPurpose := s.Binding.Intent.Action
	validPurpose := primaryPurpose == "identity.magic-link.consume" || primaryPurpose == "identity.password.signin" || primaryPurpose == "identity.username.signin" || primaryPurpose == "identity.phone.password-signin" || primaryPurpose == "identity.phone.signin"
	switch origin {
	case consumedPreAuthPrimary:
		// The password, username, phone and magic-link primaries above keep
		// their own signin as the consumer.
	case consumedPreAuthVerification:
		validPurpose = primaryPurpose == "identity.password.signup"
	case consumedPreAuthPasskey:
		validPurpose = primaryPurpose == "identity.passkey.signin-verify"
	case consumedPreAuthOAuth:
		// The OAuth signin browser carries the callback intent; the signin's
		// derived MFA challenge, not the signin itself, consumed it.
		validPurpose = primaryPurpose == "identity.oauth.callback"
		primaryPurpose = "identity.oauth.mfa-challenge"
	}
	if s.Binding.Intent.TenantID != b.TenantID || string(s.Binding.ID) != b.AnonymousFlowID || !validPurpose {
		return identity.ForbiddenError{}
	}
	primaryBytes, _ := base64.RawURLEncoding.DecodeString(string(primary))
	rows, err := q.Query(bounded, `SELECT f.record FROM `+pgx.Identifier{c.Schema}.Sanitize()+`.preauth_transactions f
JOIN identity.commands j ON j.command_id=f.command_id AND j.tenant_id=f.tenant_id AND j.purpose=$10
JOIN identity.identity_command_id_claims k ON k.command_id=j.command_id AND k.tenant_id=j.tenant_id AND k.purpose=j.purpose
WHERE f.tenant_id=$1 AND f.flow_id=$2 AND f.state='consumed'
AND f.version=$3::numeric AND f.issued_version=$4::numeric AND f.issued_at=$5 AND f.expires_at=$6
AND f.digest_version=$7 AND f.digest=$8 AND f.command_id=$9
AND j.state='committed' AND j.generation=f.generation AND k.fingerprint=f.fingerprint AND NOT k.retired
FOR SHARE OF f,j,k`, string(b.TenantID), string(s.Binding.ID), strconv.FormatUint(s.Version+2, 10), strconv.FormatUint(s.Version, 10), s.Binding.IssuedAt.Format(storedTimeLayout), s.Binding.ExpiresAt.Format(storedTimeLayout), int64(s.Cookie.KeyVersion), s.Cookie.Sum[:], primaryBytes, primaryPurpose)
	if err != nil {
		return readError(bounded, err)
	}
	var stored []byte
	err = readSessionAdmission(rows, &stored)
	rows.Close()
	if err != nil {
		return admissionError(bounded, err)
	}
	if !bytes.Equal(stored, canonical) {
		return identity.ForbiddenError{}
	}
	now, err := databaseTime(bounded)
	if err != nil {
		return err
	}
	if !preAuthCheckAcrossClocks(original, s.Binding, s.Cookie, now) {
		return identity.ForbiddenError{}
	}
	return nil
}

// preAuthCheckAcrossClocks runs PreAuthTransaction.Check on database time
// now. The issuer's application clock stamped IssuedAt and checks it there,
// so database time judges the flow at identity.DeadlineInstant(now,
// IssuedAt), as RequirePreAuth does: an IssuedAt up to
// identity.MaximumStampLead ahead is admitted and the expiry is judged no
// earlier than now.
func preAuthCheckAcrossClocks(flow session.PreAuthTransaction, binding session.PreAuthBinding, cookie session.TokenDigest, now time.Time) bool {
	at, err := identity.DeadlineInstant(now, binding.IssuedAt)
	return err == nil && flow.Check(at, binding, cookie) == nil
}
