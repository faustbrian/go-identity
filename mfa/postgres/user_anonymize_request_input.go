package mfapostgres

import (
	"context"
	"encoding/base64"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeRequestInputPage selects a finite page of the subject's keyed
// MFA request inputs. Start with an empty AfterCommandID, then retain
// NextCommandID after caller commit. Limit must be 1..64.
type UserAnonymizeRequestInputPage struct {
	AfterCommandID identity.CommandID
	Limit          uint16
}

// UserAnonymizeRequestInputPageResult describes provisional local effects.
// Held means no input was read or erased. More=false ends this traversal.
type UserAnonymizeRequestInputPageResult struct {
	Held, More    bool
	Erased        uint16
	NextCommandID identity.CommandID
}

// Format keeps command identity out of diagnostics.
func (UserAnonymizeRequestInputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeRequestInputPageResult(redacted)"))
}

// EraseUserAnonymizeRequestInputPage erases the sealed request inputs of the
// subject's keyed MFA commands, one kernel stage per mapping, under the exact
// consumer admission: the input of a terminal command, or of a key resolved
// without execution, whose command ID is retired so it can never start.
// Pending commands keep their inputs for their retry and are not listed; the
// completion stays pending until they turn terminal. Install
// postgres.UserAnonymizeMFARequestInputMigrationSource. No acknowledgement or
// whole-MFA completion is granted.
func EraseUserAnonymizeRequestInputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeRequestInputPage) (UserAnonymizeRequestInputPageResult, error) {
	var zero UserAnonymizeRequestInputPageResult
	if ctx == nil || tx == nil || selection.ID != "identity/mfa" || page.Limit == 0 || page.Limit > 64 {
		return zero, identity.InvalidInputError{Field: "user_anonymize_request_input_page"}
	}
	after := []byte{}
	if page.AfterCommandID != "" {
		if _, err := identity.ParseCommandID(string(page.AfterCommandID)); err != nil {
			return zero, identity.InvalidInputError{Field: "user_anonymize_request_input_page"}
		}
		after, _ = base64.RawURLEncoding.DecodeString(string(page.AfterCommandID))
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeRequestInputPageResult{Held: true}, nil
	}
	rows, err := tx.Query(ctx, userAnonymizeRequestInputPageSQL, string(scope.TenantID), string(scope.UserID), after, int32(page.Limit)+1)
	if err != nil {
		return zero, err
	}
	type candidate struct {
		route     string
		command   identity.CommandID
		unclaimed bool
	}
	var selected []candidate
	for rows.Next() {
		var route string
		var key []byte
		var unclaimed bool
		if err := rows.Scan(&route, &key, &unclaimed); err != nil {
			rows.Close()
			return zero, err
		}
		selected = append(selected, candidate{route: route, command: identity.CommandID(base64.RawURLEncoding.EncodeToString(key)), unclaimed: unclaimed})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return zero, err
	}
	result := UserAnonymizeRequestInputPageResult{More: len(selected) > int(page.Limit)}
	if result.More {
		selected = selected[:page.Limit]
	}
	for _, c := range selected {
		stage := kernel.StageUserAnonymizeMFARequestInputErasure
		if c.unclaimed {
			stage = kernel.StageUserAnonymizeMFAUnclaimedInputRetirement
		}
		staged, err := stage(ctx, tx, scope, c.route, c.command, selection)
		if err != nil {
			return zero, err
		}
		if staged.Status != kernel.UserAnonymizeMFARequestInputStaged {
			return zero, identity.ConflictError{}
		}
		result.Erased++
		result.NextCommandID = c.command
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

// The namespace join walks the mapping primary key per namespace, so the
// subject's mappings are found without scanning other actors.
const userAnonymizeRequestInputPageSQL = `SELECT m.route_id,m.command_id,c.command_id IS NULL FROM identity.request_key_mappings m
 JOIN identity.request_key_namespaces n USING(namespace)
 LEFT JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
 WHERE m.tenant_id=$1 AND m.actor_id=$2 AND m.actor_kind='user' AND m.method='POST'
 AND m.route_id IN (` + userAnonymizeMFARequestInputRoutesSQL + `)
 AND m.request_preparation_ciphertext IS NOT NULL AND (c.command_id IS NULL OR c.state IN ('committed','aborted')) AND m.command_id>$3
 ORDER BY m.command_id LIMIT $4::integer`

const userAnonymizeMFARequestInputRoutesSQL = `'identity.mfa.enable','identity.mfa.factor-update','identity.mfa.disable','identity.mfa.totp-uri',` +
	`'identity.mfa.otp-send','identity.mfa.otp-verify','identity.mfa.security-key-register-options'`
