package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// EmailDeliveryMetadataReadWork borrows only the selected email export's scope
// and fixed retained delivery reads. It cannot execute caller SQL, start/finish
// a transaction, expose Work or read recipient/ciphertext/provider diagnostics.
// The trusted native delivery source validates original binding metadata before
// projecting it. Use serially and never retain this invocation.
type EmailDeliveryMetadataReadWork struct {
	state *emailDeliveryMetadataReadState
}
type emailDeliveryMetadataReadState struct {
	cut         *PrivacyExportCutWork
	fragment    *PrivacyExportFragmentWork
	participant PrivacyExportStagedContributor
	deployment  string
	intents     map[string]struct{}
	otp         *emailDeliveryOTPOrigins
}

func (EmailDeliveryMetadataReadWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeliveryMetadataReadWork(redacted)"))
}
func (EmailDeliveryMetadataReadWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (EmailDeliveryMetadataReadWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

func (w EmailDeliveryMetadataReadWork) access() (Work, identity.TenantID, identity.UserID, error) {
	if w.state == nil || nilQueryDependency(w.state.participant) {
		return Work{}, "", "", invalidWork()
	}
	if w.state.cut != nil {
		t, u, _, err := w.state.cut.Scope(w.state.participant)
		if err != nil {
			return Work{}, "", "", err
		}
		return w.state.cut.state.work, t, u, nil
	}
	if w.state.fragment != nil {
		t, u, _, err := w.state.fragment.Scope(w.state.participant)
		if err != nil {
			return Work{}, "", "", err
		}
		return w.state.fragment.state.access.state.work, t, u, nil
	}
	return Work{}, "", "", invalidWork()
}

// Scope is the authenticated original tenant/subject, never caller assertions.
func (w EmailDeliveryMetadataReadWork) Scope() (identity.TenantID, identity.UserID, error) {
	_, t, u, err := w.access()
	return t, u, err
}

// EmailDeliveryMetadataIntentRead is borrowed native scope evidence, not export
// content. BindingAAD contains no recipient/body/ciphertext and is supplied only
// for the delivery owner's existing closed binding decoder. Never serialize it.
type EmailDeliveryMetadataIntentRead struct {
	IntentID, CommandPurpose, Purpose, SubjectID, LocalState string
	CommandKey, BindingAAD                                   []byte
	EffectIndex                                              int32
	StatusVersion                                            uint64
	CreatedAt, ExpiresAt                                     time.Time
	BirthCommand                                             identity.CommandID
	RegistrationUserID                                       *string
	RegistrationAcceptedOnly                                 *bool
	CommandState                                             *string
	// OriginCapabilityPurpose is set for an intent bound through the one-use
	// capability its command issued to the exported user, and names it.
	OriginCapabilityPurpose string
	// OTPOrigin is set for a pre-auth OTP send bound through the OTP store's
	// delivery origin for the exported user.
	OTPOrigin bool
}

func (EmailDeliveryMetadataIntentRead) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeliveryMetadataIntentRead(redacted)"))
}
func (EmailDeliveryMetadataIntentRead) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (EmailDeliveryMetadataIntentRead) MarshalText() ([]byte, error) { return nil, invalidWork() }

// EmailDeliveryMetadataAttemptRead is only the existing original attempt's
// bounded local generation/outcome/timestamps, with no worker or provider data.
type EmailDeliveryMetadataAttemptRead struct {
	Generation  uint32
	Number      uint8
	StartedAt   time.Time
	CompletedAt *time.Time
	Outcome     *int16
}

const emailDeliveryMetadataIndexReadySQL = `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='identity' AND c.relname='identity_delivery_export_subject'
 AND i.indrelid=pg_catalog.to_regclass('identity.delivery_intents')
 AND i.indisvalid AND i.indisready AND i.indislive
 ) AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.delivery_intents')
 AND t.tgname='identity_delivery_status_version' AND t.tgenabled<>'D')`

// Candidate membership is independent of nullable registration correlation:
// birth-command intents stay visible and fail validation if that correlation
// disappears. The immutable intent keys/purposes/subjects and no-delete trigger
// keep the selected retained set nondecreasing. No state/ciphertext filter can
// make terminal, expired or anonymization-erased payloads silently disappear.
// Direct candidates are read in effect_id keyset pages inside the one export
// transaction. The Work is READ COMMITTED, so each page sees new commits and
// FOR SHARE does not keep producers from inserting. The read is made one
// snapshot instead: intents are never deleted and the held SHARE locks freeze
// the status of every row already read, so a single-statement count after the
// last page that equals the paged count proves the paged set is exactly the
// set at that statement's snapshot. A mismatch restarts the read once, so an
// intent committed mid-read is consistently in; a second mismatch is a
// Conflict.
const emailDeliveryMetadataIntentColumnsSQL = `SELECT i.effect_id,i.command_purpose,i.purpose,i.subject_id,i.state,i.command_id,i.binding_aad,i.effect_index,i.status_version::text,i.created_at,i.expires_at,r.user_id,r.accepted_only::text,c.state
 FROM candidates x JOIN identity.delivery_intents i ON i.deployment=$1 AND i.tenant_id=$2 AND i.effect_id=x.effect_id
 LEFT JOIN identity.registration_bindings r ON r.tenant_id=i.tenant_id AND r.purpose=i.command_purpose AND r.command_id=i.command_id
 LEFT JOIN identity.commands c ON c.tenant_id=i.tenant_id AND c.purpose=i.command_purpose AND c.command_id=i.command_id
 ORDER BY i.effect_id FOR SHARE OF i`

const emailDeliveryMetadataDirectSQL = `WITH candidates AS MATERIALIZED (
 SELECT effect_id FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND subject_id=$3 AND NOT no_op
 AND (purpose IN ('identity.admin.mfa-recovery-issue','identity.email.change-notification','identity.email.current-address-confirmation','identity.email.verification-request','otp-email-change','otp-email-verification','otp-mfa','otp-step-up')
 AND command_purpose IN ('identity.admin.mfa-recovery-issue','identity.email.change-confirm','identity.email.change-request','identity.email.verification-send','identity.mfa.otp-send','identity.otp.send','identity.password.signup','identity.username.signup')
 OR command_purpose IN ('identity.delivery.enqueue'))
 AND effect_id>$4
 ORDER BY effect_id LIMIT $5
 ) ` + emailDeliveryMetadataIntentColumnsSQL

const emailDeliveryMetadataCountSQL = `SELECT (SELECT count(*) FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND NOT no_op AND (subject_id=$3
 AND (purpose IN ('identity.admin.mfa-recovery-issue','identity.email.change-notification','identity.email.current-address-confirmation','identity.email.verification-request','otp-email-change','otp-email-verification','otp-mfa','otp-step-up')
 AND command_purpose IN ('identity.admin.mfa-recovery-issue','identity.email.change-confirm','identity.email.change-request','identity.email.verification-send','identity.mfa.otp-send','identity.otp.send','identity.password.signup','identity.username.signup')
 OR command_purpose IN ('identity.delivery.enqueue'))
 OR command_id=$4 AND effect_index=0 AND purpose='identity.email.verification-request'
 AND command_purpose IN ('identity.password.signup','identity.username.signup')))
 +(SELECT count(*) FROM public.capability_identity_one_use o JOIN identity.delivery_intents i ON i.deployment=$1 AND i.tenant_id=o.tenant_id
 AND i.command_id=decode(translate(o.origin_command_id,'-_','+/')||'==','base64') AND i.effect_index=0 AND NOT i.no_op
 WHERE o.tenant_id=$2 AND o.subject_id=$3 AND o.origin_command_id IS NOT NULL AND (` + emailDeliveryMetadataOriginPairsSQL + `))`

// emailDeliveryMetadataOriginPairsSQL matches an origin capability to the
// request intent its command produced; it follows the purpose table.
const emailDeliveryMetadataOriginPairsSQL = `o.purpose='identity.password.reset-complete' AND i.command_purpose='identity.password.reset-request' AND i.purpose='identity.password.reset-request'
 OR o.purpose='identity.magic-link.consume' AND i.command_purpose='identity.magic-link.request' AND i.purpose='identity.magic-link.request'`

// emailDeliveryMetadataOriginsSQL is one keyset page of the user's origin
// capabilities. FOR SHARE freezes each origin row the read used, because the
// capability schema does not make subject, purpose or origin immutable. It
// also makes the user's own consume, finalize or supersede of those reset and
// magic links wait until the export transaction ends, at most the export
// coordinator's MaximumDuration, or fail at their own shorter deadline; correctness of the export wins over that
// rare overlap.
const emailDeliveryMetadataOriginsSQL = `SELECT origin_command_id FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND origin_command_id IS NOT NULL AND origin_command_id>$3
 AND purpose IN ('identity.password.reset-complete','identity.magic-link.consume')
 ORDER BY origin_command_id LIMIT $4 FOR SHARE`

// emailDeliveryMetadataOriginIntentsSQL reads the request intents of one page
// of origins (a comma-joined list), each with its capability purpose.
const emailDeliveryMetadataOriginIntentsSQL = `WITH candidates AS MATERIALIZED (
 SELECT i.effect_id FROM public.capability_identity_one_use o JOIN identity.delivery_intents i ON i.deployment=$1 AND i.tenant_id=o.tenant_id
 AND i.command_id=decode(translate(o.origin_command_id,'-_','+/')||'==','base64') AND i.effect_index=0 AND NOT i.no_op
 WHERE o.tenant_id=$2 AND o.subject_id=$3 AND o.origin_command_id=ANY(pg_catalog.string_to_array($4,',')) AND (` + emailDeliveryMetadataOriginPairsSQL + `)
 ) ` + emailDeliveryMetadataIntentColumnsSQL

// emailDeliveryMetadataBetweenPages is a test-only seam, nil in production,
// run after each direct page is read.
var emailDeliveryMetadataBetweenPages func()

const emailDeliveryMetadataBirthSQL = `WITH candidates AS MATERIALIZED (
 SELECT effect_id FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND command_id=$3 AND effect_index=0 AND NOT no_op
 AND purpose='identity.email.verification-request'
 AND command_purpose IN ('identity.password.signup','identity.username.signup')
 ORDER BY effect_id LIMIT 2
 ) ` + emailDeliveryMetadataIntentColumnsSQL

// ReadIntents locks at most one overflow sentinel beyond the closed profile.
// These row locks are an explicit capability of this typed wrapper, never
// smuggled through PrivacyExportCutWork's generic read-only Query contract.
func (w EmailDeliveryMetadataReadWork) ReadIntents(ctx context.Context, deployment string) ([]EmailDeliveryMetadataIntentRead, error) {
	work, t, u, err := w.access()
	if err != nil {
		return nil, err
	}
	if ctx == nil || !queryScopeText(deployment) || w.state.deployment != "" && w.state.deployment != deployment {
		return nil, work.fail(work.state.ctx, invalidWork())
	}
	rows, err := work.Query(ctx, emailDeliveryMetadataIndexReadySQL)
	if err != nil {
		return nil, err
	}
	var ready bool
	ok := rows.Next() && rows.Scan(&ready) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !ok || !ready {
		return nil, work.fail(ctx, identity.UnavailableError{})
	}
	if w.state.otp != nil {
		rows, err = work.Query(ctx, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, w.state.otp.table)
		if err != nil {
			return nil, err
		}
		ok = rows.Next() && rows.Scan(&ready) == nil && !rows.Next() && rows.Err() == nil
		rows.Close()
		if !ok || !ready {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
	}
	rows, err = work.Query(ctx, `SELECT command_id FROM identity.email_verification_tracking WHERE tenant_id=$1 AND user_id=$2 FOR SHARE`, string(t), string(u))
	if err != nil {
		return nil, err
	}
	var birth string
	ok = rows.Next() && rows.Scan(&birth) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	key, parse := base64.RawURLEncoding.DecodeString(birth)
	if !ok || parse != nil || len(key) != 16 || base64.RawURLEncoding.EncodeToString(key) != birth {
		return nil, work.fail(ctx, identity.UnavailableError{})
	}
	var result []EmailDeliveryMetadataIntentRead
	var allowed map[string]struct{}
	for attempt := 0; ; attempt++ {
		result, allowed, err = readEmailDeliveryMetadataCandidates(ctx, work, birth, deployment, string(t), string(u), key, w.state.otp)
		if err != nil {
			return nil, err
		}
		countSQL := emailDeliveryMetadataCountSQL
		if w.state.otp != nil {
			countSQL = w.state.otp.countSQL
		}
		rows, err := work.Query(ctx, countSQL, deployment, string(t), string(u), key)
		if err != nil {
			return nil, err
		}
		var count int64
		ok := rows.Next() && rows.Scan(&count) == nil && !rows.Next() && rows.Err() == nil
		rows.Close()
		if !ok {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		if count == int64(len(result)) {
			break
		}
		if attempt == 1 {
			return nil, work.fail(ctx, identity.ConflictError{})
		}
	}
	slices.SortFunc(result, func(a, b EmailDeliveryMetadataIntentRead) int { return strings.Compare(a.IntentID, b.IntentID) })
	w.state.deployment, w.state.intents = deployment, allowed
	return result, nil
}

// readEmailDeliveryMetadataCandidates reads the birth intent and every direct
// page once, de-duplicated, within the limits.
func readEmailDeliveryMetadataCandidates(ctx context.Context, work Work, birth, deployment, tenant, user string, key []byte, otp *emailDeliveryOTPOrigins) ([]EmailDeliveryMetadataIntentRead, map[string]struct{}, error) {
	limits := emailDeliveryMetadataLimits
	allowed := make(map[string]struct{})
	result := make([]EmailDeliveryMetadataIntentRead, 0)
	add := func(rows []EmailDeliveryMetadataIntentRead) error {
		for _, row := range rows {
			if _, seen := allowed[row.IntentID]; seen {
				continue
			}
			if len(result) == limits.intents {
				return identity.UnavailableError{}
			}
			result = append(result, row)
			allowed[row.IntentID] = struct{}{}
		}
		return nil
	}
	birthRows, err := readEmailDeliveryMetadataIntents(ctx, work, birth, emailDeliveryMetadataBirthSQL, deployment, tenant, key)
	if err != nil {
		return nil, nil, err
	}
	// Each page reads at most one row beyond the bound, so an overflowing set
	// locks one sentinel, never the whole remainder.
	for cursor := ""; ; {
		size := min(limits.page, limits.intents+1-len(result))
		page, err := readEmailDeliveryMetadataIntents(ctx, work, birth, emailDeliveryMetadataDirectSQL, deployment, tenant, user, cursor, size)
		if err != nil {
			return nil, nil, err
		}
		if err := add(page); err != nil {
			return nil, nil, work.fail(ctx, err)
		}
		if len(page) < size {
			break
		}
		cursor = page[len(page)-1].IntentID
		if emailDeliveryMetadataBetweenPages != nil {
			emailDeliveryMetadataBetweenPages()
		}
	}
	for cursor := ""; ; {
		size := min(limits.page, limits.intents+1-len(result))
		origins, err := readEmailDeliveryMetadataOrigins(ctx, work, tenant, user, cursor, size)
		if err != nil {
			return nil, nil, err
		}
		if len(origins) > 0 {
			page, err := readEmailDeliveryMetadataIntents(ctx, work, birth, emailDeliveryMetadataOriginIntentsSQL, deployment, tenant, user, strings.Join(origins, ","))
			if err != nil {
				return nil, nil, err
			}
			for i := range page {
				if page[i].OriginCapabilityPurpose = emailDeliveryMetadataOriginCapability(page[i].CommandPurpose); page[i].OriginCapabilityPurpose == "" {
					return nil, nil, work.fail(ctx, identity.UnavailableError{})
				}
			}
			if err := add(page); err != nil {
				return nil, nil, work.fail(ctx, err)
			}
		}
		if len(origins) < size {
			break
		}
		cursor = origins[len(origins)-1]
		if emailDeliveryMetadataBetweenPages != nil {
			emailDeliveryMetadataBetweenPages()
		}
	}
	for cursor := []byte{}; otp != nil; {
		size := min(limits.page, limits.intents+1-len(result))
		commands, err := readEmailDeliveryMetadataOTPCommands(ctx, work, otp, tenant, user, cursor, size)
		if err != nil {
			return nil, nil, err
		}
		if len(commands) > 0 {
			page, err := readEmailDeliveryMetadataIntents(ctx, work, birth, otp.intentsSQL, deployment, tenant, user, commands[0], commands[len(commands)-1])
			if err != nil {
				return nil, nil, err
			}
			for i := range page {
				page[i].OTPOrigin = true
			}
			if err := add(page); err != nil {
				return nil, nil, work.fail(ctx, err)
			}
		}
		if len(commands) < size {
			break
		}
		cursor = commands[len(commands)-1]
		if emailDeliveryMetadataBetweenPages != nil {
			emailDeliveryMetadataBetweenPages()
		}
	}
	if err := add(birthRows); err != nil {
		return nil, nil, work.fail(ctx, err)
	}
	return result, allowed, nil
}

// readEmailDeliveryMetadataOTPCommands reads one page of the user's OTP
// delivery origin command keys, strictly ascending.
func readEmailDeliveryMetadataOTPCommands(ctx context.Context, work Work, otp *emailDeliveryOTPOrigins, tenant, user string, cursor []byte, size int) ([][]byte, error) {
	rows, err := work.Query(ctx, otp.pageSQL, tenant, user, cursor, size)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var command []byte
		if err := rows.Scan(&command); err != nil || len(command) != 16 || len(out) > 0 && bytes.Compare(command, out[len(out)-1]) <= 0 {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		out = append(out, command)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// readEmailDeliveryMetadataOrigins reads one page of the user's origin
// capability commands, each a canonical command ID.
func readEmailDeliveryMetadataOrigins(ctx context.Context, work Work, tenant, user, cursor string, size int) ([]string, error) {
	rows, err := work.Query(ctx, emailDeliveryMetadataOriginsSQL, tenant, user, cursor, size)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var origin string
		if err := rows.Scan(&origin); err != nil {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		if _, err := identity.ParseCommandID(origin); err != nil || len(out) > 0 && origin <= out[len(out)-1] {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		out = append(out, origin)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// readEmailDeliveryMetadataIntents runs one bounded candidate statement and
// decodes its rows; the caller owns the bound and ordering.
func readEmailDeliveryMetadataIntents(ctx context.Context, work Work, birth, sql string, args ...any) ([]EmailDeliveryMetadataIntentRead, error) {
	rows, err := work.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EmailDeliveryMetadataIntentRead
	for rows.Next() {
		var row EmailDeliveryMetadataIntentRead
		var version string
		var accepted *string
		if err := rows.Scan(&row.IntentID, &row.CommandPurpose, &row.Purpose, &row.SubjectID, &row.LocalState, &row.CommandKey, &row.BindingAAD, &row.EffectIndex, &version, &row.CreatedAt, &row.ExpiresAt, &row.RegistrationUserID, &accepted, &row.CommandState); err != nil {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		if accepted != nil {
			if *accepted != "true" && *accepted != "false" {
				return nil, work.fail(ctx, identity.UnavailableError{})
			}
			value := *accepted == "true"
			row.RegistrationAcceptedOnly = &value
		}
		value, err := strconv.ParseUint(version, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != version {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		row.StatusVersion = value
		row.BirthCommand = identity.CommandID(birth)
		row.CreatedAt = row.CreatedAt.UTC()
		row.ExpiresAt = row.ExpiresAt.UTC()
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

const emailDeliveryMetadataAttemptsSQL = `SELECT generation,attempt_number,started_at,completed_at,outcome::bigint
 FROM identity.delivery_attempt_history WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3
 ORDER BY generation LIMIT 11`

// ReadAttempts accepts only an intent returned by this invocation's fixed
// scoped read. The owning intent SHARE lock fences async claim/completion and
// payload-retention updates until the original export transaction completes.
func (w EmailDeliveryMetadataReadWork) ReadAttempts(ctx context.Context, intent string) ([]EmailDeliveryMetadataAttemptRead, error) {
	work, t, _, err := w.access()
	if err != nil {
		return nil, err
	}
	if ctx == nil || w.state.deployment == "" {
		return nil, work.fail(work.state.ctx, invalidWork())
	}
	if _, ok := w.state.intents[intent]; !ok {
		return nil, work.fail(ctx, identity.ForbiddenError{})
	}
	rows, err := work.Query(ctx, emailDeliveryMetadataAttemptsSQL, w.state.deployment, string(t), intent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []EmailDeliveryMetadataAttemptRead
	for rows.Next() {
		if len(result) == 10 {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		row, err := scanEmailDeliveryAttempt(rows, nil)
		if err != nil {
			return nil, work.fail(ctx, err)
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

// MaximumEmailDeliveryMetadataAttemptBatch is the most intents one
// ReadAttemptsFor call accepts: with each intent's ten attempts and one
// overflow sentinel it stays within one Work.Query result of 256 rows.
const MaximumEmailDeliveryMetadataAttemptBatch = 23

const emailDeliveryMetadataAttemptBatchSQL = `SELECT effect_id,generation,attempt_number,started_at,completed_at,outcome FROM (
 SELECT effect_id,generation,attempt_number,started_at,completed_at,outcome::bigint,row_number() OVER (PARTITION BY effect_id ORDER BY generation) AS n
 FROM identity.delivery_attempt_history WHERE deployment=$1 AND tenant_id=$2 AND effect_id=ANY(pg_catalog.string_to_array($3,','))
 ) x WHERE n<=11 ORDER BY effect_id,generation`

// ReadAttemptsFor reads the attempts of up to
// MaximumEmailDeliveryMetadataAttemptBatch intents in one statement. Each
// intent must be one this invocation's read returned, and so is SHARE-locked:
// every attempt writer locks the intent first, so the attempts are frozen from
// that read on. The result names every requested intent.
func (w EmailDeliveryMetadataReadWork) ReadAttemptsFor(ctx context.Context, intents []string) (map[string][]EmailDeliveryMetadataAttemptRead, error) {
	work, t, _, err := w.access()
	if err != nil {
		return nil, err
	}
	if ctx == nil || w.state.deployment == "" || len(intents) == 0 || len(intents) > MaximumEmailDeliveryMetadataAttemptBatch {
		return nil, work.fail(work.state.ctx, invalidWork())
	}
	result := make(map[string][]EmailDeliveryMetadataAttemptRead, len(intents))
	for _, intent := range intents {
		if _, ok := w.state.intents[intent]; !ok {
			return nil, work.fail(ctx, identity.ForbiddenError{})
		}
		if _, dup := result[intent]; dup {
			return nil, work.fail(ctx, invalidWork())
		}
		result[intent] = nil
	}
	rows, err := work.Query(ctx, emailDeliveryMetadataAttemptBatchSQL, w.state.deployment, string(t), strings.Join(intents, ","))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var effect string
		row, err := scanEmailDeliveryAttempt(rows, &effect)
		if err != nil {
			return nil, work.fail(ctx, err)
		}
		attempts, ok := result[effect]
		if !ok || len(attempts) == 10 {
			return nil, work.fail(ctx, identity.UnavailableError{})
		}
		result[effect] = append(attempts, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// scanEmailDeliveryAttempt decodes one attempt row, after its effect ID when
// effect is non-nil.
func scanEmailDeliveryAttempt(rows *WorkRows, effect *string) (EmailDeliveryMetadataAttemptRead, error) {
	var row EmailDeliveryMetadataAttemptRead
	var gen int64
	var number int16
	var outcome *int64
	dest := []any{&gen, &number, &row.StartedAt, &row.CompletedAt, &outcome}
	if effect != nil {
		dest = append([]any{effect}, dest...)
	}
	if err := rows.Scan(dest...); err != nil || gen < 1 || gen > 4294967295 || number < 1 || number > 10 {
		return row, identity.UnavailableError{}
	}
	if outcome != nil {
		if *outcome < 1 || *outcome > 12 || *outcome == 2 {
			return row, identity.UnavailableError{}
		}
		value := int16(*outcome)
		row.Outcome = &value
	}
	row.Generation, row.Number = uint32(gen), uint8(number)
	row.StartedAt = row.StartedAt.UTC()
	if row.CompletedAt != nil {
		v := row.CompletedAt.UTC()
		row.CompletedAt = &v
	}
	return row, nil
}
