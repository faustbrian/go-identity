package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeDeliveryOrigin identifies one committed native delivery for the
// original authenticated recipient. It carries no address, payload or proof of
// current eligibility. It does not authorize erasure or acknowledge a consumer.
type UserAnonymizeDeliveryOrigin struct {
	CommandID          identity.CommandID
	CommandFingerprint [32]byte
	CommandGeneration  uint64
	ChallengeID        string
	EffectID           string
	EffectIndex        uint16
}

// Format keeps pseudonymous original identifiers out of diagnostics.
func (UserAnonymizeDeliveryOrigin) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.UserAnonymizeDeliveryOrigin(redacted)"))
}

// UserAnonymizeDeliveryOrigins is one bounded admitted window. More is only a
// cursor hint, not proof that the account's historical delivery work is complete.
// Held returns no origins and leaves the supplied cursor unchanged.
type UserAnonymizeDeliveryOrigins struct {
	Origins    []UserAnonymizeDeliveryOrigin
	NextAfter  identity.CommandID
	More, Held bool
}

// Format keeps page cursors and original identifiers out of diagnostics.
func (UserAnonymizeDeliveryOrigins) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.UserAnonymizeDeliveryOrigins(redacted)"))
}

// ReadUserAnonymizeDeliveryOrigins discovers only committed origins recorded
// prospectively by native Send. The caller supplies a finite context and owns
// the existing transaction, retaining its exact account/generation admission
// and hold locks until its own effect finishes. Selection must be the frozen
// identity/delivery contract from trusted worker configuration. Pass an empty
// after initially; limit bounds the indexed origin window to 1..16.
//
// Once UserAnonymizeDeliveryOriginsMFALoginMigrationSource has run, origins
// also name pre-auth MFA login sends (identity.mfa.otp-send) besides
// identity.otp.send; a consumer must handle both command purposes.
//
// Install UserAnonymizeDeliveryOriginsMigrationSource first. Missing historical
// origins, suppressed sends and recipient-free custody remain unclassified.
// This function never matches addresses, reads payloads, starts transactions,
// erases delivery, changes commands or creates acknowledgement records.
func ReadUserAnonymizeDeliveryOrigins(ctx context.Context, tx pgx.Tx, schema string, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after identity.CommandID, limit int) (UserAnonymizeDeliveryOrigins, error) {
	var zero UserAnonymizeDeliveryOrigins
	if ctx == nil || tx == nil || !validSchema(schema) || selection.ID != "identity/delivery" || limit < 1 || limit > 16 {
		return zero, ErrInvalidCommand
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, ErrInvalidCommand
	}
	cursor := []byte{}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, ErrInvalidCommand
		}
		cursor, _ = base64.RawURLEncoding.Strict().DecodeString(string(after))
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	page := UserAnonymizeDeliveryOrigins{NextAfter: after, Held: admission.Held}
	if admission.Held {
		return page, nil
	}
	rows, err := tx.Query(ctx, strings.ReplaceAll(readUserAnonymizeDeliveryOriginsSQL, "@schema@", pgx.Identifier{schema}.Sanitize()), string(scope.TenantID), string(scope.UserID), cursor, int32(limit+1))
	if err != nil {
		return zero, challengeFailure(ctx)
	}
	defer rows.Close()
	for rows.Next() {
		var origin UserAnonymizeDeliveryOrigin
		var command, fingerprint []byte
		var generation string
		var effectIndex int32
		if err := rows.Scan(&command, &fingerprint, &generation, &origin.ChallengeID, &origin.EffectID, &effectIndex); err != nil {
			return zero, challengeFailure(ctx)
		}
		if len(page.Origins) == limit {
			page.More = true
			break
		}
		origin.CommandID, err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(command))
		origin.CommandGeneration, _ = strconv.ParseUint(generation, 10, 64)
		if err != nil || len(command) != 16 || len(fingerprint) != 32 || origin.CommandGeneration == 0 || strconv.FormatUint(origin.CommandGeneration, 10) != generation || effectIndex != 0 {
			return zero, ErrUnavailable
		}
		origin.CommandFingerprint = [32]byte(fingerprint)
		origin.EffectIndex = uint16(effectIndex)
		page.Origins = append(page.Origins, origin)
		page.NextAfter = origin.CommandID
	}
	if rows.Err() != nil {
		return zero, challengeFailure(ctx)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return page, nil
}

const readUserAnonymizeDeliveryOriginsSQL = `SELECT o.command_id,o.command_fingerprint,o.command_generation::text,o.challenge_id,o.effect_id,o.effect_index
 FROM @schema@.user_anonymize_delivery_origins o
 JOIN identity.commands j ON (j.tenant_id,j.command_id,j.purpose,j.generation)
  =(o.tenant_id,o.command_id,o.command_purpose,o.command_generation)
 WHERE o.tenant_id=$1 AND o.user_id=$2 AND o.command_id>$3 AND j.state='committed'
 ORDER BY o.command_id LIMIT $4`

func (p *issuanceContributor) persistNativeDeliveryOrigin(ctx context.Context, w kernel.Work, binding identity.CommandBinding, custody issuanceCustody) error {
	// Legacy/private issuance without the genuine native recipient snapshot
	// cannot be retrospectively classified from its destination or user binding.
	// The pre-auth MFA login send carries the MFA owner's resolved recipient
	// instead of native initiation, and is recorded only once the projection
	// admits its command purpose.
	op, opErr := boundIssuanceOperation(binding)
	login := opErr == nil && op == mfaLoginSendOperation()
	if custody.recipient == nil || !login && (p.store.initiation == nil || binding.OperationID != "identity.otp.send") {
		return nil
	}
	ready, args := `SELECT pg_catalog.to_regclass($1) IS NOT NULL,true`, []any{pgx.Identifier{p.store.schema}.Sanitize() + ".user_anonymize_delivery_origins"}
	if login {
		ready = userAnonymizeDeliveryOriginsMFALoginReadySQL
		args = append(args, kernel.OTPDeliveryOriginPurposeCheck, kernel.OTPDeliveryOriginOriginalPurposeCheck, kernel.OTPDeliveryOriginTemporaryPurposeCheck)
	}
	rows, err := w.Query(ctx, ready, args...)
	if err != nil {
		return err
	}
	var installed, admitted bool
	if !rows.Next() || rows.Scan(&installed, &admitted) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return ErrUnavailable
	}
	rows.Close()
	if !installed || !admitted {
		return nil
	}
	subject := string(binding.UserID)
	if login {
		// validateSendRecipient bound the recipient to the challenge subject.
		subject = string(custody.recipient.User.ID)
	}
	challenge, err := custody.challenge.Bindings()
	if err != nil {
		return ErrInvalidCommand
	}
	continuation, err := challenge.Continuation.Bindings()
	if err != nil || validateSendRecipient(*custody.recipient, continuation.Scope, binding) != nil {
		return ErrInvalidCommand
	}
	plan, err := p.prepared.Plan()
	if err != nil || len(plan.Intents) != 1 || plan.Intents[0].EffectIndex != 0 {
		return ErrInvalidCommand
	}
	command, ok := ownershipID(string(binding.CommandID))
	if !ok {
		return ErrInvalidCommand
	}
	n, err := w.Exec(ctx, `INSERT INTO `+pgx.Identifier{p.store.schema}.Sanitize()+`.user_anonymize_delivery_origins
 (tenant_id,user_id,command_id,command_purpose,command_fingerprint,command_generation,challenge_id,effect_id,effect_index)
 SELECT c.tenant_id,$1,c.issue_command_id,c.issue_command_purpose,c.issue_fingerprint,j.generation,c.challenge_id,$2,0
 FROM `+pgx.Identifier{p.store.schema}.Sanitize()+`.challenges c
 JOIN identity.commands j ON (j.tenant_id,j.command_id,j.purpose)=(c.tenant_id,c.issue_command_id,c.issue_command_purpose)
 WHERE c.tenant_id=$3 AND c.challenge_id=$4 AND c.issue_command_id=$5 AND c.issue_command_purpose=$6
 AND c.subject_id=$7 AND j.state='pending'`, string(custody.recipient.User.ID), plan.Intents[0].EffectID,
		string(binding.TenantID), continuation.Scope.ChallengeID, command, binding.OperationID, subject)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalidCommand
	}
	return ctx.Err()
}
