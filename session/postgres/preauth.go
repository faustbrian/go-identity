package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// PreAuthWriter borrows bounded query/write operations from the original sole
// coordinator transaction. Exec returns affected rows, never a transaction or
// commit operation. The owner must fence scope/lifetime and abort/poison on
// every error. Autocommit pools, replicas and independently begun transactions
// are forbidden in production composition; this interface does not prove that
// ownership and must never be supplied from client input.
type PreAuthWriter[R SessionRows] interface {
	SessionQueryer[R]
	Exec(context.Context, string, ...any) (int64, error)
}

// PreAuthUse binds one pre-auth reservation to the exact frozen authenticated
// command, complete coordinator fingerprint and positive ownership generation.
// Values are structural correlation, not authentication or journal authority.
// The owning native participant derives them from its live sealed Work; never
// accept them from requests. Policy and tenant must match the original flow.
// Ordinary actions match directly except the closed recovery relations.
// SSO recovery has a separate selector binding its named recipient, scope and
// original service authorization policy; ordinary selectors cannot admit it.
type PreAuthUse struct {
	Command     identity.CommandBinding
	Fingerprint [32]byte
	Generation  uint64
}

// Format hides correlated custody.
func (PreAuthUse) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PreAuthUse(redacted)"))
}

// MarshalJSON rejects implicit custody disclosure.
func (PreAuthUse) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRecord }

// MarshalText rejects implicit custody disclosure.
func (PreAuthUse) MarshalText() ([]byte, error) { return nil, ErrInvalidRecord }

func (u PreAuthUse) valid(s session.PreAuthTransactionSpec) bool {
	_, err := identity.ParseCommandID(string(u.Command.CommandID))
	i := s.Binding.Intent
	if err != nil || u.Fingerprint == ([32]byte{}) || u.Generation == 0 || u.Command.TenantID != i.TenantID || u.Command.PolicyID != i.PolicyID || u.Command.PolicyVersion != i.PolicyVersion {
		return false
	}
	if i.Purpose == session.PreAuthPhonePasswordRecovery {
		// The core's validPreAuthBinding fixes this original action at issuance.
		// Only completion consumes it; rewriting Action would invalidate cookie
		// custody and renewing it would create a second recovery authority.
		op := identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.password-reset-complete", SchemaID: "identity.phone.password-reset-complete.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
		return i.Action == "identity.phone.password-reset-request" && i.Remember == (session.RememberPolicy{}) && i.IdentifierBinding != ([32]byte{}) && u.Command.ValidateFor(op) == nil
	}
	if i.Purpose == session.PreAuthEmailOTPPasswordRecovery {
		return i.Action == session.EmailOTPPasswordRecoveryAction && i.Remember == (session.RememberPolicy{}) &&
			i.IdentifierBinding != ([32]byte{}) && i.CallbackURL == "" && u.Command.ValidateFor(identity.OTPPasswordResetOperation()) == nil
	}
	return u.Command.OperationID == i.Action
}

func preAuthContext(ctx context.Context, q any, c Config, record session.PreAuthTransaction) (context.Context, context.CancelFunc, session.PreAuthTransactionSpec, []byte, error) {
	return preAuthSelectedContext(ctx, q, c, record, session.PreAuthProviderBinding{})
}

func preAuthSelectedContext(ctx context.Context, q any, c Config, record session.PreAuthTransaction, provider session.PreAuthProviderBinding) (context.Context, context.CancelFunc, session.PreAuthTransactionSpec, []byte, error) {
	return preAuthProfileContext(ctx, q, c, record, provider, false)
}

func preAuthProfileContext(ctx context.Context, q any, c Config, record session.PreAuthTransaction, provider session.PreAuthProviderBinding, recovery bool) (context.Context, context.CancelFunc, session.PreAuthTransactionSpec, []byte, error) {
	return preAuthOwnerContext(ctx, q, c, record, preAuthIssueProfile{provider: provider, recovery: recovery})
}

func preAuthOwnerContext(ctx context.Context, q any, c Config, record session.PreAuthTransaction, profile preAuthIssueProfile) (context.Context, context.CancelFunc, session.PreAuthTransactionSpec, []byte, error) {
	invalid := func() (context.Context, context.CancelFunc, session.PreAuthTransactionSpec, []byte, error) {
		return nil, nil, session.PreAuthTransactionSpec{}, nil, identity.InvalidInputError{Field: "session_preauth"}
	}
	if ctx == nil || nilSessionHandle(q) || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute {
		return invalid()
	}
	s, err := profile.projection(record)
	if err != nil || s.Version > ^uint64(0)-2 {
		return invalid()
	}
	canonical, err := encodePreAuth(record)
	if err != nil {
		return invalid()
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	if bounded.Err() != nil {
		err = readError(bounded, bounded.Err())
		stop()
		return nil, nil, session.PreAuthTransactionSpec{}, nil, err
	}
	return bounded, stop, s, canonical, nil
}

// InsertPreAuth stages the original issued record inside the owned initiation
// command. It never reveals a cookie, samples/renews timestamps, closes the
// transaction or writes a command journal. Duplicate IDs/digests deny; they
// cannot overwrite or resurrect terminal flows. The issuance owner must recover
// ambiguous insertion by the existing command, not call this to mint another
// record. Public initiation/receipt recovery wiring is still separate work.
func InsertPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction) error {
	return insertSelectedPreAuth(ctx, q, c, record, session.PreAuthProviderBinding{})
}

func insertSelectedPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, provider session.PreAuthProviderBinding) error {
	return insertPreAuthProfile(ctx, q, c, record, provider, false)
}

func insertPreAuthProfile[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, provider session.PreAuthProviderBinding, recovery bool) error {
	return insertPreAuthOwner(ctx, q, c, record, preAuthIssueProfile{provider: provider, recovery: recovery})
}

func insertPreAuthOwner[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, profile preAuthIssueProfile) error {
	bounded, stop, s, canonical, err := preAuthOwnerContext(ctx, q, c, record, profile)
	if err != nil {
		return err
	}
	defer stop()
	if s.Version != 1 {
		return identity.InvalidInputError{Field: "session_preauth"}
	}
	b := s.Binding
	count, err := q.Exec(bounded, `INSERT INTO `+pgx.Identifier{c.Schema}.Sanitize()+`.preauth_transactions(tenant_id,flow_id,record,issued_at,expires_at,digest_version,digest,issued_version,version,state)
 VALUES($1,$2,$3,$4,$5,$6,$7,1,1,'issued') ON CONFLICT DO NOTHING`, string(b.Intent.TenantID), string(b.ID), canonical, b.IssuedAt.Format(storedTimeLayout), b.ExpiresAt.Format(storedTimeLayout), int64(s.Cookie.KeyVersion), s.Cookie.Sum[:])
	return preAuthWriteResult(bounded, count, err)
}

// RequirePreAuth locks and admits only the exact original issued primary flow.
// It checks all binding fields, original version/cookie and database time AFTER
// lock acquisition. Success is not authentication or one-use consumption.
// Current access policy and credential owners remain the consuming workflow's
// checks. It retains no handle/cursor and performs no independent IO or write.
func RequirePreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction) error {
	return requireSelectedPreAuth(ctx, q, c, record, session.PreAuthProviderBinding{})
}

func requireSelectedPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, provider session.PreAuthProviderBinding) error {
	return requirePreAuthProfile(ctx, q, c, record, provider, false)
}

func requirePreAuthProfile[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, provider session.PreAuthProviderBinding, recovery bool) error {
	return requirePreAuthOwner(ctx, q, c, record, preAuthIssueProfile{provider: provider, recovery: recovery})
}

func requirePreAuthOwner[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, profile preAuthIssueProfile) error {
	bounded, stop, s, canonical, err := preAuthOwnerContext(ctx, q, c, record, profile)
	if err != nil {
		return err
	}
	defer stop()
	return lockPreAuthOwner(bounded, q, c, record, s, canonical, nil, false, profile)
}

// ReservePreAuth changes issued to reserved exactly once under an update lock,
// binding the frozen command/fingerprint/generation. It does not authenticate
// or consume the flow. Commit/recovery is the existing coordinator's owner;
// expiration, retries and connection loss never release or renew a reservation.
func ReservePreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, use PreAuthUse) error {
	return transitionPreAuth(ctx, q, c, record, use, false)
}

// FinalizePreAuth consumes only the exact reserved owner, after locked primary
// time and complete original binding checks. Invoke in the same transaction as
// protected session/link effects. An error must abort the entire transaction.
// Terminal replay denies, even with the same command; the coordinator returns
// its original historical receipt instead of reexecuting this transition.
func FinalizePreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, use PreAuthUse) error {
	return transitionPreAuth(ctx, q, c, record, use, true)
}

func transitionPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, use PreAuthUse, final bool) error {
	return transitionPreAuthProfile(ctx, q, c, record, use, final, false)
}

func transitionPreAuthProfile[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, use PreAuthUse, final, passkeyTOTP bool) error {
	return transitionSelectedPreAuth(ctx, q, c, record, use, preAuthTransitionSelection{final: final, passkeyTOTP: passkeyTOTP})
}

type preAuthTransitionSelection struct {
	final              bool
	passkeyTOTP        bool
	provider           session.PreAuthProviderBinding
	ssoRecovery        session.SSORecoveryPreAuthScope
	oauthAuthorization session.OAuthAuthorizationPreAuthScope
	oneTapLink         bool
	oauthMFAChallenge  bool
}

func transitionSelectedPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, use PreAuthUse, selection preAuthTransitionSelection) error {
	recovery := selection.ssoRecovery != (session.SSORecoveryPreAuthScope{})
	profile := preAuthIssueProfile{provider: selection.provider, recovery: recovery, oauthAuthorization: selection.oauthAuthorization}
	bounded, stop, s, canonical, err := preAuthOwnerContext(ctx, q, c, record, profile)
	if err != nil {
		return err
	}
	defer stop()
	if !selection.allows(use, s) {
		return identity.InvalidInputError{Field: "session_preauth_use"}
	}
	var custody *PreAuthUse
	if selection.final {
		custody = &use
	}
	if err = lockPreAuthOwner(bounded, q, c, record, s, canonical, custody, true, profile); err != nil {
		return err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(use.Command.CommandID))
	state, successor := "reserved", s.Version+1
	if selection.final {
		state, successor = "consumed", s.Version+2
	}
	count, err := q.Exec(bounded, `UPDATE `+pgx.Identifier{c.Schema}.Sanitize()+`.preauth_transactions SET state=$3,version=$4::numeric,command_id=$5,fingerprint=$6,generation=$7::numeric
 WHERE tenant_id=$1 AND flow_id=$2`, string(s.Binding.Intent.TenantID), string(s.Binding.ID), state, strconv.FormatUint(successor, 10), command, use.Fingerprint[:], strconv.FormatUint(use.Generation, 10))
	return preAuthWriteResult(bounded, count, err)
}

func (s preAuthTransitionSelection) allows(use PreAuthUse, record session.PreAuthTransactionSpec) bool {
	switch {
	case s.oauthAuthorization != (session.OAuthAuthorizationPreAuthScope{}):
		return s.provider == (session.PreAuthProviderBinding{}) && s.ssoRecovery == (session.SSORecoveryPreAuthScope{}) && !s.passkeyTOTP && validOAuthAuthorizationPreAuthUse(use, record)
	case s.ssoRecovery != (session.SSORecoveryPreAuthScope{}):
		return s.provider == (session.PreAuthProviderBinding{}) && !s.passkeyTOTP && validSSORecoveryPreAuthUse(use, record, s.ssoRecovery)
	case s.oneTapLink:
		return s.provider != (session.PreAuthProviderBinding{}) && validOneTapLinkPreAuthUse(use, record)
	case s.provider != (session.PreAuthProviderBinding{}):
		return validOneTapPreAuthUse(use, record)
	case s.passkeyTOTP:
		return validMFAPasskeyPreAuthUse(use, record)
	case s.oauthMFAChallenge:
		return validOAuthMFAChallengePreAuthUse(use, record)
	default:
		return use.valid(record)
	}
}

func preAuthWriteResult(ctx context.Context, count int64, err error) error {
	if err != nil || ctx.Err() != nil {
		return readError(ctx, err)
	}
	if count != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func lockPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, s session.PreAuthTransactionSpec, canonical []byte, use *PreAuthUse, update bool) error {
	return lockSelectedPreAuth(ctx, q, c, record, s, canonical, use, update, session.PreAuthProviderBinding{})
}

func lockSelectedPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, s session.PreAuthTransactionSpec, canonical []byte, use *PreAuthUse, update bool, provider session.PreAuthProviderBinding) error {
	return lockPreAuthProfile(ctx, q, c, record, s, canonical, use, update, provider, false)
}

func lockPreAuthProfile[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, s session.PreAuthTransactionSpec, canonical []byte, use *PreAuthUse, update bool, provider session.PreAuthProviderBinding, recovery bool) error {
	return lockPreAuthOwner(ctx, q, c, record, s, canonical, use, update, preAuthIssueProfile{provider: provider, recovery: recovery})
}

func lockPreAuthOwner[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, s session.PreAuthTransactionSpec, canonical []byte, use *PreAuthUse, update bool, profile preAuthIssueProfile) error {
	if err := lockPreAuthRecord(ctx, q, c, s, canonical, use, update); err != nil {
		return err
	}
	clockRows, err := q.Query(ctx, `SELECT clock_timestamp()`)
	if err != nil {
		return readError(ctx, err)
	}
	if nilSessionHandle(clockRows) {
		return identity.UnavailableError{}
	}
	var now time.Time
	err = readSessionAdmission(clockRows, &now)
	clockRows.Close()
	if err != nil {
		return admissionError(ctx, err)
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return readError(ctx, cause)
	}
	// The issuer's application clock stamped IssuedAt, and issuance checks it
	// on that clock (PreAuthIssueExecutor.preparePreAuth). Database time
	// decides ExpiresAt. Judging at the latest of the two never admits a flow
	// past its expiry, and refuses an IssuedAt more than
	// identity.MaximumStampLead ahead of database time, which also bounds rows
	// staged without the issuer.
	if now, err = identity.DeadlineInstant(now, s.Binding.IssuedAt); err != nil {
		return identity.ForbiddenError{}
	}
	if profile.oauthAuthorization != (session.OAuthAuthorizationPreAuthScope{}) {
		err = record.CheckOAuthAuthorization(now, s.Binding, profile.oauthAuthorization, s.Cookie)
	} else if profile.recovery {
		bound, bindErr := record.SSORecoveryBindings()
		if bindErr != nil {
			return identity.ForbiddenError{}
		}
		err = record.CheckSSORecovery(now, s.Binding, bound.Scope, s.Cookie)
	} else if profile.provider == (session.PreAuthProviderBinding{}) {
		err = record.Check(now, s.Binding, s.Cookie)
	} else {
		err = record.CheckProvider(now, s.Binding, profile.provider, s.Cookie)
	}
	if err != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// Original record exclusion is shared by live admission and proven-noncommit
// release. Only live admission checks expiry: expiry cannot strand an owner
// after its protected transaction is authoritatively proven not to have committed.
func lockPreAuthRecord[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, s session.PreAuthTransactionSpec, canonical []byte, use *PreAuthUse, update bool) error {
	state, version, lock := "issued", s.Version, "SHARE"
	if use != nil {
		state, version = "reserved", s.Version+1
	}
	if update {
		lock = "UPDATE"
	}
	args := []any{string(s.Binding.Intent.TenantID), string(s.Binding.ID), state, strconv.FormatUint(version, 10), strconv.FormatUint(s.Version, 10), s.Binding.IssuedAt.Format(storedTimeLayout), s.Binding.ExpiresAt.Format(storedTimeLayout), int64(s.Cookie.KeyVersion), s.Cookie.Sum[:]}
	sql := `SELECT record FROM ` + pgx.Identifier{c.Schema}.Sanitize() + `.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2 AND state=$3 AND version=$4::numeric AND issued_version=$5::numeric AND issued_at=$6 AND expires_at=$7 AND digest_version=$8 AND digest=$9`
	if use != nil {
		command, _ := base64.RawURLEncoding.DecodeString(string(use.Command.CommandID))
		sql += ` AND command_id=$10 AND fingerprint=$11 AND generation=$12::numeric`
		args = append(args, command, use.Fingerprint[:], strconv.FormatUint(use.Generation, 10))
	}
	rows, err := q.Query(ctx, sql+` FOR `+lock, args...)
	if err != nil {
		return readError(ctx, err)
	}
	if nilSessionHandle(rows) {
		return identity.UnavailableError{}
	}
	var payload []byte
	err = readSessionAdmission(rows, &payload)
	rows.Close()
	if err != nil {
		return admissionError(ctx, err)
	}
	if _, err = decodePreAuth(payload); err != nil {
		return identity.UnavailableError{}
	}
	if !bytes.Equal(canonical, payload) {
		return identity.ForbiddenError{}
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return readError(ctx, cause)
	}
	return nil
}
