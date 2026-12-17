package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// AdminMFARecoveryIssueRecipientQuery selects the exact channel already named
// by the independently approved typed issue intent. It contains no address,
// preferred-channel policy or asserted current security epochs. Construction
// grants no approval or authority; only trusted native composition may use the
// returned snapshot to derive the original issuing command, once.
type AdminMFARecoveryIssueRecipientQuery struct {
	TenantID            identity.TenantID
	UserID              identity.UserID
	IdentifierID        identity.IdentifierID
	Kind                identity.IdentifierKind
	IdentifierVersion   uint64
	VerificationVersion uint64
}

// Validate checks exact bounded IDs, email/phone kind and positive original
// approved versions. It performs no discovery or permission check.
func (q AdminMFARecoveryIssueRecipientQuery) Validate() error {
	for _, value := range []string{string(q.TenantID), string(q.UserID), string(q.IdentifierID)} {
		if _, err := identity.ParseIdentifierID(value); err != nil {
			return invalidRecipient()
		}
	}
	if q.Kind != identity.IdentifierEmail && q.Kind != identity.IdentifierPhone || q.IdentifierVersion == 0 || q.VerificationVersion == 0 {
		return invalidRecipient()
	}
	return nil
}

func (AdminMFARecoveryIssueRecipientQuery) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFARecoveryIssueRecipientQuery(redacted)"))
}
func (AdminMFARecoveryIssueRecipientQuery) MarshalJSON() ([]byte, error) {
	return nil, invalidRecipient()
}
func (AdminMFARecoveryIssueRecipientQuery) MarshalText() ([]byte, error) {
	return nil, invalidRecipient()
}

// ObserveAdminMFARecoveryIssueRecipient performs the initial exact primary read
// before target epochs have been frozen into an issuing command. It requires
// the original approved channel ID/kind/versions and returns current positive
// user, identifier and credential authority epochs in the native RecipientRecord.
// This is neither proof nor a renewable lease: trusted composition must freeze
// that snapshot once and use RequireAdminMFARecoveryIssueRecipient in the same
// issuing Work. Do not call it to renew or replace a retained command's scope;
// use the stricter ResolveAdminMFARecoveryIssueRecipient for bound selections.
func (r *Repository) ObserveAdminMFARecoveryIssueRecipient(ctx context.Context, q AdminMFARecoveryIssueRecipientQuery) (RecipientRecord, error) {
	return r.resolveAdminMFARecoveryIssueRecipient(ctx, q)
}

// ResolveAdminMFARecoveryIssueRecipient reads only the original approved
// identifier ID for the known target. The trusted MFA composition must derive
// selected from the same typed intent whose digest it carries. The selection
// grants no approval or authority; missing, changed or ineligible state denies.
// The returned native snapshot is for trusted delivery composition only, never
// an administrator response. RequireAdminMFARecoveryIssueRecipient must fence
// it in the issuing Work before protected effects.
func (r *Repository) ResolveAdminMFARecoveryIssueRecipient(ctx context.Context, selected AdminMFARecoveryIssueChannel) (RecipientRecord, error) {
	if selected.validate() != nil {
		return RecipientRecord{}, invalidRecipient()
	}
	record, err := r.resolveAdminMFARecoveryIssueRecipient(ctx, adminMFARecoveryIssueRecipientQuery(selected))
	if err != nil {
		return RecipientRecord{}, err
	}
	if !adminMFARecoveryIssueRecipientMatches(selected, record) {
		return RecipientRecord{}, identity.ForbiddenError{}
	}
	return record, nil
}

func (r *Repository) resolveAdminMFARecoveryIssueRecipient(ctx context.Context, q AdminMFARecoveryIssueRecipientQuery) (RecipientRecord, error) {
	if ctx == nil || r == nil || r.pool == nil || r.pool.Raw() == nil || r.maximumDuration <= 0 || r.maximumDuration > time.Minute || q.Validate() != nil {
		return RecipientRecord{}, invalidRecipient()
	}
	bounded, stop := context.WithTimeout(ctx, r.maximumDuration)
	defer stop()
	if err := bounded.Err(); err != nil {
		return RecipientRecord{}, readFailure(bounded, err)
	}
	// This is the existing verified-identifier primary-key read profile, not a
	// canonical address/preferred-channel search or a directory scan.
	rows, err := r.pool.Raw().Query(bounded, recipientColumns+` WHERE i.tenant_id=$1 AND i.user_id=$2 AND i.identifier_id=$3 AND i.kind=$4 LIMIT 2`, string(q.TenantID), string(q.UserID), string(q.IdentifierID), string(q.Kind))
	if err != nil {
		return RecipientRecord{}, readFailure(bounded, err)
	}
	defer rows.Close()
	record, err := readAdminMFARecoveryIssueRecipientObservation(q, rows)
	if bounded.Err() != nil {
		return RecipientRecord{}, readFailure(bounded, bounded.Err())
	}
	if err != nil {
		var denied identity.ForbiddenError
		if errors.As(err, &denied) {
			return RecipientRecord{}, denied
		}
		return RecipientRecord{}, readFailure(bounded, err)
	}
	return record, nil
}

func adminMFARecoveryIssueRecipientQuery(selected AdminMFARecoveryIssueChannel) AdminMFARecoveryIssueRecipientQuery {
	i := selected.identifier
	return AdminMFARecoveryIssueRecipientQuery{TenantID: selected.tenant, UserID: selected.user, IdentifierID: i.IdentifierID, Kind: i.Kind, IdentifierVersion: i.IdentifierVersion, VerificationVersion: i.VerificationVersion}
}

func readAdminMFARecoveryIssueRecipientObservation(q AdminMFARecoveryIssueRecipientQuery, rows recipientRows) (RecipientRecord, error) {
	if q.Validate() != nil {
		return RecipientRecord{}, invalidRecipient()
	}
	query := RecipientQuery{TenantID: q.TenantID, UserID: q.UserID, Kind: q.Kind, Eligibility: RecipientVerified}
	record, err := readRecipientSelection(query, rows, true)
	if err != nil {
		return RecipientRecord{}, err
	}
	if !adminMFARecoveryIssueRecipientQueryMatches(q, record) {
		return RecipientRecord{}, identity.ForbiddenError{}
	}
	return record, nil
}

func adminMFARecoveryIssueRecipientQueryMatches(q AdminMFARecoveryIssueRecipientQuery, record RecipientRecord) bool {
	return q.Validate() == nil && record.Validate() == nil && !record.Suppressed &&
		record.Query.TenantID == q.TenantID && record.Query.UserID == q.UserID &&
		record.Query.Kind == q.Kind && record.Query.Eligibility == RecipientVerified &&
		record.Identifier.ID == q.IdentifierID && record.Identifier.Version == q.IdentifierVersion &&
		record.Verification.Version == q.VerificationVersion
}

func adminMFARecoveryIssueRecipientMatches(selected AdminMFARecoveryIssueChannel, record RecipientRecord) bool {
	i := selected.identifier
	return selected.validate() == nil && adminMFARecoveryIssueRecipientQueryMatches(adminMFARecoveryIssueRecipientQuery(selected), record) &&
		record.UserAuthorityVersion == i.User.UserAuthorityVersion &&
		record.IdentifierAuthorityVersion == i.User.IdentifierAuthorityVersion &&
		record.CredentialAuthorityVersion == i.User.CredentialAuthorityVersion
}

// RequireAdminMFARecoveryIssueRecipient binds the frozen primary snapshot to
// this exact original native issue command. Its existing channel field binds
// the approved identifier/versions/security epochs and intent digest, while the
// canonical intent field must carry that same digest. RequireRecipient owns the
// active-user then identifier SHARE locks and full snapshot equality through
// commit/abort. It neither reads another channel nor starts asynchronous work.
// Live failures poison Work even when ignored. Actor/approval/reset authority
// and actual capability/delivery phases remain separate required owners.
func RequireAdminMFARecoveryIssueRecipient(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command, selected AdminMFARecoveryIssueChannel, original RecipientRecord) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil || !adminMFARecoveryIssueRecipientCommandMatches(command, binding, registration, selected, original) {
		return w.fail(ctx, invalidRecipient())
	}
	return w.RequireRecipient(ctx, owner, original)
}

func adminMFARecoveryIssueRecipientCommandMatches(command identity.Command, binding identity.CommandBinding, registration FeatureRegistration, selected AdminMFARecoveryIssueChannel, original RecipientRecord) bool {
	if !adminMFARecoveryIssueRecipientMatches(selected, original) || !adminMFARecoveryIssueChannelCommandMatches(command, binding, registration, selected) {
		return false
	}
	spec, ok := adminMFARecoveryIssueOriginalIssueCommand(command)
	if !ok {
		return false
	}
	digest, ok := adminMFARecoveryIssueOriginalDigest(spec.Fields, "admin.mfa.recovery.issue.intent.digest")
	return ok && bytes.Equal(digest, selected.intentDigest[:])
}
