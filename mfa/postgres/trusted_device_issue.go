package mfapostgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

const trustedDeviceTimeLayout = "2006-01-02T15:04:05.000000000Z"

// TrustedDeviceIssueConfig explicitly selects the optional password+TOTP
// issuance profile. SessionSchema is the already selected native session store;
// it is never supplied by a request. LookupKey is independent device HMAC
// material. Policy has no default. This value owns no pool or transaction.
type TrustedDeviceIssueConfig struct {
	Deployment      string
	SessionSchema   string
	Policy          mfa.TrustedDevicePolicy
	LookupKey       session.TrustedDeviceLookupKey
	MaximumDuration time.Duration
}

// TrustedDeviceTOTPCompletionIssuer borrows only the exact native MFA Work.
// It neither authenticates a password nor generates a token. The selected
// native session effect must already have persisted the completed replacement
// session in this Work. Immutable configuration permits independent calls;
// each Work and its completion handle remain serial-use capabilities.
type TrustedDeviceTOTPCompletionIssuer struct{ config TrustedDeviceIssueConfig }

// NewTrustedDeviceTOTPCompletionIssuer freezes explicit configuration without
// IO. Install TrustedDeviceIssueMigrationSource only when selecting this feature.
// Zero configuration, a non-dedicated session schema or an unbounded read denies.
func NewTrustedDeviceTOTPCompletionIssuer(c TrustedDeviceIssueConfig) (*TrustedDeviceTOTPCompletionIssuer, error) {
	if !trustedDeviceScopeID(c.Deployment) || !trustedDeviceSessionSchema(c.SessionSchema) ||
		c.Policy == (mfa.TrustedDevicePolicy{}) || c.LookupKey == (session.TrustedDeviceLookupKey{}) ||
		c.MaximumDuration <= 0 || c.MaximumDuration > 5*time.Second {
		return nil, identity.InvalidInputError{Field: "trusted_device_issue"}
	}
	c.Deployment, c.SessionSchema = strings.Clone(c.Deployment), strings.Clone(c.SessionSchema)
	return &TrustedDeviceTOTPCompletionIssuer{config: c}, nil
}

// TrustedDeviceIssueInput borrows the original prepared token and the exact
// just-persisted session. TrustDevice must also be true in the original native
// command's mfa.trust-device field. ID is display identity, not a credential.
// Issuance time comes exclusively from Session; ExpiresAt must fit the selected
// policy's original window. Both instants must be microsecond-exact; they are
// never rounded. The caller must not regenerate this input on replay.
type TrustedDeviceIssueInput struct {
	TrustDevice bool
	ID          mfa.TrustedDeviceID
	Token       session.Token
	Session     session.Session
	ExpiresAt   time.Time
}

// TrustedDeviceIssueReceipt retains only the original in-memory delivery
// custody. Copies share one release claim. It is not serializable, a journal
// result or a token-recovery mechanism; durable history retains disposition
// and digest, never the token. Zero and unknown-commit outcomes release nothing.
type TrustedDeviceIssueReceipt struct{ state *trustedDeviceIssueReceipt }

type trustedDeviceIssueReceipt struct {
	binding   identity.CommandBinding
	operation identity.FeatureOperation
	device    mfa.TrustedDevice
	token     session.Token
	released  atomic.Bool
}

// Release transfers the original token once after the trusted native caller
// has obtained this exact committed coordinator result. The structural result
// is not itself authentication: never accept it from a client or a recovered
// history endpoint. No token is reconstructed or minted for retries. Token
// copies retain session's separate shared Reveal-once boundary.
func (r TrustedDeviceIssueReceipt) Release(result identity.CommandResult) (mfa.TrustedDevice, session.Token, error) {
	if r.state == nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted ||
		result.Binding != r.state.binding || result.Feature == nil || result.Feature.Operation != r.state.operation {
		return mfa.TrustedDevice{}, session.Token{}, identity.ForbiddenError{}
	}
	if !r.state.released.CompareAndSwap(false, true) {
		return mfa.TrustedDevice{}, session.Token{}, identity.ForbiddenError{}
	}
	return r.state.device, r.state.token, nil
}

// Issue records one original credential only after the actual locked TOTP
// completion and matching password+TOTP replacement-session issuance in the
// same original native Apply. A session struct, scalar counter or copied handle
// alone cannot authorize it. The persisted owner-relevant public projections,
// active family and current-command issuance row must agree, not only their IDs.
// The session owner retains its own full canonical RequireSession check.
//
// Missing selection or authority denies. Duplicate origin/digest returns
// Conflict; storage failures return Unavailable and cancellation is preserved.
// Every error must abort the owning coordinator transaction. This method owns
// no transaction, callback, login, use/rotation or recovery path. Never expose
// the returned original custody until the coordinator reports known commit.
func (i *TrustedDeviceTOTPCompletionIssuer) Issue(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, completed LockedTOTPCompletion, input TrustedDeviceIssueInput) (TrustedDeviceIssueReceipt, error) {
	deny := func() (TrustedDeviceIssueReceipt, error) {
		return TrustedDeviceIssueReceipt{}, identity.ForbiddenError{}
	}
	if ctx == nil || i == nil {
		return TrustedDeviceIssueReceipt{}, identity.InvalidInputError{Field: "trusted_device_issue"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	feature, ok := command.Feature()
	if !ok || !input.TrustDevice || !trustedDeviceIssueSelected(feature.Fields) {
		return deny()
	}
	bounded, stop := context.WithTimeout(ctx, i.config.MaximumDuration)
	defer stop()
	scope, factor, primary, err := RequireRecordedTOTPCompletion(bounded, w, owner, command, completed)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	s, err := input.Session.Bindings()
	if err != nil {
		return deny()
	}
	m, err := input.Session.MFAAuthentication().Bindings()
	if err != nil || s.Authentication.Kind != session.AuthenticationVerified ||
		s.Authentication.Proof.Method != "password" || s.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose ||
		m.Method != "totp" || m.CommandID != feature.Binding.CommandID || m.PrimaryCommandID != primary ||
		string(scope.PrimaryProofID) != string(primary) || scope.VerificationCommandID != "" || scope.PasskeyCommandID != "" || scope.OAuthCommandID != "" ||
		s.TenantID != scope.TenantID || identity.SubjectID(s.UserID) != scope.SubjectID || s.Audience != scope.Audience ||
		m.ContinuationID != identity.CommandID(scope.ID) || m.ContinuationScopeDigest != factor.ScopeDigest ||
		m.ContinuationVersion != scope.Version || m.FactorID != factor.FactorID || m.EnrollmentVersion != factor.EnrollmentVersion ||
		m.FactorAuthorityVersion != factor.FactorAuthorityVersion || !m.ValidUntil.Equal(scope.ExpiresAt) ||
		!s.Authentication.Proof.IssuedAt.Equal(scope.IssuedAt) || !s.Authentication.Proof.ExpiresAt.Equal(scope.PrimaryProofExpiresAt) ||
		s.Version != 1 || s.FamilyVersion != 1 {
		return deny()
	}
	remember, rememberErr := s.Remember.Bindings()
	originalRemember, originalErr := scope.RememberPolicy.Bindings()
	if rememberErr != nil || originalErr != nil || remember != originalRemember {
		return deny()
	}
	if !trustedDeviceIssueTime(s.IssuedAt) || !trustedDeviceIssueTime(input.ExpiresAt) {
		return deny()
	}
	device, err := mfa.NewTrustedDevice(input.ID, scope.SubjectID, input.ExpiresAt, 1)
	if err != nil {
		return deny()
	}
	lookup, err := input.Token.DigestForTrustedDevice(i.config.LookupKey, session.TrustedDeviceLookupScope{Deployment: i.config.Deployment, TenantID: s.TenantID, UserID: s.UserID})
	if err != nil {
		return deny()
	}
	commandID, err := base64.RawURLEncoding.Strict().DecodeString(string(feature.Binding.CommandID))
	if err != nil || len(commandID) != 16 {
		return deny()
	}
	queryArgs, authorityJSON, err := trustedDeviceIssueSessionArguments(input.Session, commandID)
	if err != nil {
		return deny()
	}
	// The session owner retains full canonical admission and RequireSession;
	// this acyclic seam compares only the public projections this owner consumes.
	query := strings.ReplaceAll(trustedDeviceIssueSessionSQL, "@schema@", pgx.Identifier{i.config.SessionSchema}.Sanitize())
	var present bool
	err = completionTOTPStore(w).query(bounded, query, queryArgs, &present)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, attemptStoreError(bounded, err)
	}
	if !present {
		return deny()
	}
	now, err := w.DatabaseTime(bounded)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	if _, err := i.config.Policy.Evaluate(now, s.IssuedAt, device); err != nil {
		return deny()
	}
	if _, err := input.Session.Lifetime(now); err != nil || now.Before(m.VerifiedAt) || !now.Before(m.ValidUntil) {
		return deny()
	}
	keyVersion, sum := lookup.Bindings()
	n, err := w.Exec(bounded, trustedDeviceIssueInsertSQL,
		string(s.TenantID), string(s.UserID), string(device.ID), i.config.Deployment, int64(keyVersion), sum[:],
		s.IssuedAt.UTC(), device.ExpiresAt.UTC(),
		factor.FactorID, strconv.FormatUint(factor.EnrollmentVersion, 10), strconv.FormatUint(factor.FactorAuthorityVersion, 10), commandID,
		string(primary), string(scope.ID), factor.ScopeDigest[:], strconv.FormatUint(scope.Version, 10),
		i.config.SessionSchema, s.SessionID, strconv.FormatUint(s.Version, 10), s.FamilyID, strconv.FormatUint(s.FamilyVersion, 10),
		int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], string(authorityJSON))
	if err != nil {
		return TrustedDeviceIssueReceipt{}, attemptStoreError(bounded, err)
	}
	if n != 1 {
		return TrustedDeviceIssueReceipt{}, identity.ConflictError{}
	}
	return TrustedDeviceIssueReceipt{state: &trustedDeviceIssueReceipt{binding: feature.Binding, operation: feature.Operation, device: device, token: input.Token}}, nil
}

func trustedDeviceIssueSessionArguments(record session.Session, commandID []byte) ([]any, []byte, error) {
	s, err := record.Bindings()
	if err != nil {
		return nil, nil, err
	}
	m, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return nil, nil, err
	}
	remember, err := s.Remember.Bindings()
	if err != nil {
		return nil, nil, err
	}
	lifetime, err := record.Lifetime(s.IssuedAt)
	if err != nil {
		return nil, nil, err
	}
	authority, err := s.Authority.Bindings()
	if err != nil {
		return nil, nil, err
	}
	authenticationJSON, authenticationErr := json.Marshal(s.Authentication)
	factorJSON, factorErr := json.Marshal(m)
	authorityJSON, authorityErr := json.Marshal(authority)
	rememberJSON, rememberErr := json.Marshal(remember)
	if authenticationErr != nil || factorErr != nil || authorityErr != nil || rememberErr != nil {
		return nil, nil, identity.UnavailableError{}
	}
	return []any{string(s.TenantID), string(s.UserID), s.SessionID, s.FamilyID,
		strconv.FormatUint(s.Version, 10), strconv.FormatUint(s.FamilyVersion, 10), int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], lifetime.ExpiresAt.UTC().Format(trustedDeviceTimeLayout),
		string(authenticationJSON), string(factorJSON), string(authorityJSON), string(rememberJSON),
		s.IssuedAt.UTC().Format(time.RFC3339Nano), s.LastActivityAt.UTC().Format(time.RFC3339Nano), commandID}, authorityJSON, nil
}

func trustedDeviceIssueTime(instant time.Time) bool {
	return !instant.IsZero() && instant.Year() >= 1 && instant.Year() <= 9999 && instant.Nanosecond()%1000 == 0
}

const trustedDeviceIssueSessionSQL = `SELECT true FROM @schema@.sessions s
JOIN @schema@.families f USING(tenant_id,family_id,user_id)
JOIN @schema@.session_issuances j ON j.tenant_id=s.tenant_id AND j.user_id=s.user_id AND j.session_id=s.session_id AND j.family_id=s.family_id
WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.session_id=$3 AND s.family_id=$4
AND s.version=$5::numeric AND s.family_version=$6::numeric AND f.version=$6::numeric
AND s.state='active' AND f.state='active' AND s.digest_version=$7 AND s.digest=$8 AND s.expires_at=$9
AND s.record->>'TenantID'=$1 AND s.record->>'UserID'=$2 AND s.record->>'SessionID'=$3 AND s.record->>'FamilyID'=$4
AND s.record->'Version'=to_jsonb(s.version) AND s.record->'FamilyVersion'=to_jsonb(s.family_version)
AND s.record->'Authentication'=$10::jsonb AND s.record->'MFA'=$11::jsonb
AND s.record->'Authority'=$12::jsonb AND s.record->'Remember'=$13::jsonb
AND s.record->>'IssuedAt'=$14 AND s.record->>'LastActivityAt'=$15
AND j.command_id=$16 AND j.purpose='identity.mfa.totp-verify'
FOR SHARE OF s,f,j`

const trustedDeviceIssueInsertSQL = `INSERT INTO identity_mfa.trusted_devices
(tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,primary_command_id,
continuation_id,continuation_scope_digest,continuation_version,session_schema,session_id,session_version,
family_id,family_version,session_digest_version,session_digest,session_authority)
VALUES($1,$2,$3,$4,'active',1,$5,$6,$7,$8,$9,$10::numeric,$11::numeric,$12,'identity.mfa.totp-verify',$13,
$14,$15,$16::numeric,$17,$18,$19::numeric,$20,$21::numeric,$22,$23,$24::jsonb) ON CONFLICT DO NOTHING`

func trustedDeviceIssueSelected(fields []identity.FeatureField) bool {
	for _, field := range fields {
		if field.Name == "mfa.trust-device" {
			return field.Value.Kind == identity.FeatureBool && field.Value.Bool
		}
	}
	return false
}

func trustedDeviceScopeID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, character := range []byte(value) {
		if character < 33 || character > 126 {
			return false
		}
	}
	return true
}

func trustedDeviceSessionSchema(value string) bool {
	if len(value) < 1 || len(value) > 63 || value == "public" || value == "identity" || value == "identity_mfa" || value == "information_schema" || strings.HasPrefix(value, "pg_") {
		return false
	}
	for index, character := range []byte(value) {
		if !(character >= 'a' && character <= 'z' || character == '_' || index > 0 && character >= '0' && character <= '9') {
			return false
		}
	}
	return true
}

// Format redacts configuration, correlated record identity and bearer custody.
func (TrustedDeviceIssueConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceIssueConfig(redacted)"))
}
func (*TrustedDeviceTOTPCompletionIssuer) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceTOTPCompletionIssuer(redacted)"))
}
func (TrustedDeviceIssueInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceIssueInput(redacted)"))
}
func (TrustedDeviceIssueReceipt) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceIssueReceipt(redacted)"))
}

// MarshalJSON and MarshalText prevent automatic export of native custody.
func (TrustedDeviceIssueConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDeviceIssueConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*TrustedDeviceTOTPCompletionIssuer) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*TrustedDeviceTOTPCompletionIssuer) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDeviceIssueInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDeviceIssueInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDeviceIssueReceipt) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDeviceIssueReceipt) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
