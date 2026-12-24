package postgres

import (
	"context"
	"encoding/base64"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// This is only the coordinator's final journal write, never commit/rollback or
// independently minted mutation authority. Required contributor finalization
// and staged audit must be proven before its future public caller invokes it.
func terminalizeJournal(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte, result identity.CommandResult, class string) error {
	return terminalizeJournalWith(ctx, tx, q, r, owner, result, class, false)
}

// terminalizeJournal applies the coordinator's selected terminal custody.
func (c *Coordinator) terminalizeJournal(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte, result identity.CommandResult, class string) error {
	return terminalizeJournalWith(ctx, tx, q, r, owner, result, class, c.eraseAbortedPasswordPreparations)
}

func terminalizeJournalWith(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte, result identity.CommandResult, class string, eraseAbortedPasswordPreparations bool) error {
	if !validJournalInput(ctx, tx, q, owner, time.Minute) || r.disposition != journalOwned || r.generation == 0 {
		return identity.InvalidInputError{Field: "command_terminal"}
	}
	state := "aborted"
	if result.Outcome == identity.CommitOutcomeCommitted {
		if class != "committed" {
			return identity.InvalidInputError{Field: "command_terminal"}
		}
		state = "committed"
	} else {
		if class == "reauthentication-required" && (q.feature == nil || !oauthReauthenticationOperation(*q.feature)) {
			return identity.InvalidInputError{Field: "command_terminal"}
		}
		switch class {
		case "denied", "conflict", "cancelled", "deadline-exceeded", "dependency-failure", "reauthentication-required":
		default:
			return identity.InvalidInputError{Field: "command_terminal"}
		}
	}
	body, e := encodeJournalResultRetry(q, result, r.failureCode, class, r.retryAt)
	if e != nil {
		return e
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var matched, eraseRetainedPreparation bool
	if oauthProviderRefreshPreparationClaim(q) {
		// The refresh path already requires the preparation schema. Read the
		// scalar profile directly so terminalizing never encodes the retained
		// token ciphertext just to check a journal flag.
		e = tx.QueryRow(ctx, oauthProviderRefreshTerminalFenceSQL, id, string(q.tenant), q.purpose,
			strconv.FormatUint(r.generation, 10), owner[:]).Scan(&matched, &eraseRetainedPreparation)
	} else if oauthRPReauthenticationStartClaim(q) || oauthRPReauthenticationClaim(q) {
		// Both protected RP paths can use the native locked admission without
		// the optional external precheck. End custody on the definitive receipt
		// for either actual preparation profile, but never for an ordinary row.
		e = tx.QueryRow(ctx, oauthReauthenticationTerminalFenceSQL, id, string(q.tenant), q.purpose,
			strconv.FormatUint(r.generation, 10), owner[:]).Scan(&matched, &eraseRetainedPreparation)
	} else if oneTapCallbackClaim(q) || oauthProxyForwardClaim(q) || oauthProxyStartClaim(q) || ssoEnterpriseCallbackClaim(q) || ssoEnterpriseGrantRefreshClaim(q) {
		// These selected external-admission profiles can retain temporary native
		// credentials. That custody ends only with their definitive receipt.
		e = tx.QueryRow(ctx, ssoEnterpriseCallbackTerminalFenceSQL, id, string(q.tenant), q.purpose,
			strconv.FormatUint(r.generation, 10), owner[:]).Scan(&matched, &eraseRetainedPreparation)
	} else {
		// Ordinary relay issuance remains compatible without preparation
		// columns. Only a stored gated profile can erase retained output.
		optionalPreparation := (q.purpose == "identity.account.link-token" || q.purpose == "identity.account.unlink") && q.feature == nil || ssoSAMLLogoutRelayIssueClaim(q)
		e = tx.QueryRow(ctx, optionalCommandPreparationTerminalFenceSQL, id, string(q.tenant), q.purpose, strconv.FormatUint(r.generation, 10), owner[:], optionalPreparation).Scan(&matched, &eraseRetainedPreparation)
	}
	if e != nil {
		return readFailure(ctx, e)
	}
	if !matched {
		return identity.ConflictError{}
	}
	// RP-start preparation temporarily carries encrypted PKCE/state custody.
	// Once terminal, its native transaction row is the sole secret owner so the
	// RP profile's later erasure cannot leave a recoverable journal duplicate
	// (REFERENCE_CONFIGURATION.md, struct:ref.oauth.rp_transaction). Pending and
	// uncertain starts retain original recovery output. Prepared account changes
	// erase temporary provider-response/issuance checkpoints only alongside
	// the definitive receipt (TRANSACTION_CONTRACT.md, provider effects). Profile
	// detection uses row metadata so ordinary schemas need no optional columns;
	// scope-only recovery does not require the original request's secret input.
	preparationErasure := ""
	if oauthRPInitiationClaim(q) && !oauthRPReauthenticationStartClaim(q) || oneTapStartClaim(q) || ssoEnterpriseStartClaim(q) || eraseRetainedPreparation {
		preparationErasure = ",preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL"
	}
	// An aborted completion or admin password set keeps no receipt that needs
	// its prepared output, and nothing ties that output to a recipient. With
	// CoordinatorConfig.EraseAbortedPasswordPreparations its custody ends with
	// the aborted terminal.
	if eraseAbortedPasswordPreparations && state == "aborted" && abortedPasswordPreparationPurpose(q.purpose) {
		preparationErasure = ",preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL"
	}
	// Ordinary installations need not select the optional preparation schema.
	// Their unchanged SQL must not even reference its absent columns.
	tag, e := tx.Exec(ctx, `WITH instant AS (SELECT clock_timestamp() AS now)
UPDATE identity.commands SET state=$4,result_version=1,terminal_class=$5,result=$6,terminal_at=instant.now,updated_at=instant.now`+preparationErasure+`
FROM instant WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND lease_until>instant.now`, id, string(q.tenant), q.purpose, state, class, body)
	if e != nil {
		return readFailure(ctx, e)
	}
	if tag.RowsAffected() != 1 {
		return identity.ConflictError{}
	}
	return nil
}

const oauthProviderRefreshTerminalFenceSQL = `SELECT state='pending' AND generation=$4::numeric AND lease_owner=$5,
 coalesce(preparation_profile IN (2,4), false)
 FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 FOR UPDATE`

const ssoEnterpriseCallbackTerminalFenceSQL = `SELECT state='pending' AND generation=$4::numeric AND lease_owner=$5,
 coalesce(preparation_profile=4, false)
 FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 FOR UPDATE`

const oauthReauthenticationTerminalFenceSQL = `SELECT state='pending' AND generation=$4::numeric AND lease_owner=$5
 AND coalesce(preparation_profile IN (3,4), false), true
 FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 FOR UPDATE`

const optionalCommandPreparationTerminalFenceSQL = `SELECT state='pending' AND generation=$4::numeric AND lease_owner=$5,
CASE WHEN $6 THEN (j.purpose='identity.account.link-token' AND coalesce(to_jsonb(j)->>'preparation_profile','')='5')
 OR (j.purpose='identity.account.unlink' AND coalesce(to_jsonb(j)->>'preparation_profile','')='6')
 OR (j.purpose='identity.sso.saml-logout-relay-issue' AND coalesce(to_jsonb(j)->>'preparation_profile','')='4') ELSE false END
FROM identity.commands j WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 FOR UPDATE`
