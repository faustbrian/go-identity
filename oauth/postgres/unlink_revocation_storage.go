package postgres

import (
	"context"
	"encoding/base64"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type unlinkRevocationScope struct {
	TenantID                    identity.TenantID
	UserID                      identity.UserID
	AccountID                   identity.AccountID
	CommandID                   identity.CommandID
	BeforeVersion, AfterVersion uint64
}

func (s unlinkRevocationScope) arguments() ([]any, error) {
	if _, err := identity.ParseIdentifierID(string(s.TenantID)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	if _, err := identity.ParseIdentifierID(string(s.UserID)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	if _, err := identity.ParseAccountID(string(s.AccountID)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	id, err := base64.RawURLEncoding.DecodeString(string(s.CommandID))
	if err != nil || len(id) != 16 || base64.RawURLEncoding.EncodeToString(id) != string(s.CommandID) ||
		s.BeforeVersion == 0 || s.BeforeVersion == math.MaxUint64 || s.AfterVersion != s.BeforeVersion+1 {
		return nil, identity.ForbiddenError{}
	}
	return []any{string(s.TenantID), string(s.UserID), string(s.AccountID), id, s.BeforeVersion, s.AfterVersion}, nil
}

func unlinkRevocationCommandScope(spec identity.AccountUnlinkCommand) unlinkRevocationScope {
	c := spec.Change
	return unlinkRevocationScope{TenantID: c.TenantID, UserID: c.UserID, AccountID: c.AccountID,
		CommandID: spec.Binding.CommandID, BeforeVersion: c.ExpectedAccountVersion, AfterVersion: c.ExpectedAccountVersion + 1}
}

// The protected unlink Work already owns the still-linked account lock. Move
// only its exact active vault row; all copied metadata stays unchanged so the
// original authenticated envelope cannot be rebound to a successor or provider.
func stageUnlinkRevocation(ctx context.Context, w kernel.AccountUnlinkWork, owner kernel.AccountUnlinkContributor, schema string, providers map[string][32]byte) error {
	if ctx == nil || !rpSchemaName(schema) {
		return identity.InvalidInputError{Field: "oauth_unlink_revocation"}
	}
	spec, err := w.PersistenceIntent(owner)
	if err != nil {
		return err
	}
	if !spec.RevokeProvider {
		return identity.ForbiddenError{}
	}
	args, err := unlinkRevocationCommandScope(spec).arguments()
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, `SELECT provider_id FROM `+rpQuotedSchema(schema)+`.token_sets
 WHERE tenant_id=$1 AND user_id=$2 AND account_id=$3 AND account_version=$4::numeric AND social_link_version=$5::numeric FOR UPDATE`,
		args[0], args[1], args[2], spec.Change.ExpectedAccountVersion, spec.Change.ExpectedSocialLinkVersion)
	if err != nil {
		return err
	}
	var provider string
	valid := rows.Next() && rows.Scan(&provider) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !valid {
		return identity.ConflictError{}
	}
	digest, ok := providers[provider]
	if !ok || digest == ([32]byte{}) {
		return identity.ForbiddenError{}
	}
	args = append(args, spec.Change.ExpectedSocialLinkVersion, provider, digest[:])
	statement := strings.ReplaceAll(unlinkRevocationStageSQL, "@schema@", rpQuotedSchema(schema))
	n, err := w.Exec(ctx, statement, args...)
	if err != nil {
		return rpTokenVaultFailure(ctx, true)
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func verifyStagedUnlinkRevocation(ctx context.Context, w kernel.AccountUnlinkWork, owner kernel.AccountUnlinkContributor, schema string) error {
	if ctx == nil || !rpSchemaName(schema) {
		return identity.InvalidInputError{Field: "oauth_unlink_revocation"}
	}
	spec, final, err := w.Command(owner)
	if err != nil {
		return err
	}
	if !final || !spec.RevokeProvider {
		return identity.ForbiddenError{}
	}
	args, err := unlinkRevocationCommandScope(spec).arguments()
	if err != nil {
		return err
	}
	args = append(args, spec.Change.ExpectedSocialLinkVersion)
	statement := strings.ReplaceAll(unlinkRevocationVerifySQL, "@schema@", rpQuotedSchema(schema))
	rows, err := w.Query(ctx, statement, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var valid bool
	if !rows.Next() || rows.Scan(&valid) != nil || rows.Next() || rows.Err() != nil || !valid {
		return identity.ConflictError{}
	}
	return nil
}

const unlinkRevocationStageSQL = `WITH detached AS (
 DELETE FROM @schema@.token_sets WHERE tenant_id=$1 AND user_id=$2 AND account_id=$3
 AND account_version=$5::numeric AND social_link_version=$7::numeric AND provider_id=$8 RETURNING *
), stamp AS (SELECT clock_timestamp() AS now)
INSERT INTO @schema@.unlink_revocations(tenant_id,user_id,account_id,command_id,previous_version,result_version,
 provider_id,issuer,client_id,configuration_version,account_version,social_link_version,version,social_connection_version,
 requested_scopes,granted_scopes,scope_reported,received_at_seconds,received_at_nanoseconds,
 access_expires_at_seconds,access_expires_at_nanoseconds,token_ciphertext,configuration_digest,state,staged_at,expires_at)
 SELECT tenant_id,user_id,account_id,$4,$5::numeric,$6::numeric,provider_id,issuer,client_id,configuration_version,
 account_version,social_link_version,version,social_connection_version,requested_scopes,granted_scopes,scope_reported,
 received_at_seconds,received_at_nanoseconds,access_expires_at_seconds,access_expires_at_nanoseconds,
 token_ciphertext,$9,'pending',stamp.now,stamp.now+interval '5 minutes' FROM detached CROSS JOIN stamp`

const unlinkRevocationVerifySQL = `SELECT EXISTS(SELECT 1 FROM @schema@.unlink_revocations
 WHERE tenant_id=$1 AND user_id=$2 AND account_id=$3 AND command_id=$4
 AND previous_version=$5::numeric AND result_version=$6::numeric AND account_version=$5::numeric
 AND social_link_version=$7::numeric AND state='pending' AND token_ciphertext IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM @schema@.token_sets WHERE tenant_id=$1 AND user_id=$2 AND account_id=$3)`
