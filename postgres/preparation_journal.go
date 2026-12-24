package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Preparation is a phase of the existing command journal, not independent
// execution authority. generate is eligibility to commit the start marker;
// it is never permission to run entropy before that commit is acknowledged.
// The feature owns authenticated encryption/opening of output. This layer
// retains only its bounded ciphertext and original generation provenance.
type preparationReservation struct {
	admission         FeaturePreparationAdmission
	emailResetUser    identity.UserID
	mfaOTPLoginUser   identity.UserID
	mfaActiveTOTPUser identity.UserID
	journal           journalReservation
	generate          bool
	output            []byte
	outputGeneration  uint64
}

// Call only after lockCommandClaim has matched the immutable original intent.
// All closure remains with the coordinator. No callbacks or network work run
// while the journal lock is held. An expired lease can transfer ownership,
// but can never infer that randomness was not used from absent ciphertext.
func reservePreparationJournal(ctx context.Context, tx pgx.Tx, q claimRequest, d claimDisposition, owner [16]byte, lease time.Duration, selected ...int16) (preparationReservation, error) {
	expectedProfile := int16(1)
	if len(selected) > 1 {
		return preparationReservation{}, invalidPreparation()
	}
	if len(selected) == 1 {
		expectedProfile = selected[0]
	}
	if expectedProfile < 1 || expectedProfile > 6 {
		return preparationReservation{}, invalidPreparation()
	}
	if oauthReauthenticationPreparationOnly(q.purpose) && (expectedProfile != 3 && expectedProfile != 4 ||
		!oauthRPReauthenticationStartClaim(q) && !oauthRPReauthenticationClaim(q)) {
		return preparationReservation{}, invalidPreparation()
	}
	if expectedProfile == 5 && (q.purpose != "identity.account.link-token" || q.feature != nil) {
		return preparationReservation{}, invalidPreparation()
	}
	if expectedProfile == 6 && (q.purpose != "identity.account.unlink" || q.feature != nil) {
		return preparationReservation{}, invalidPreparation()
	}
	if (ssoEnterpriseStartClaim(q) || ssoOAuth2CallbackClaim(q) || ssoSAMLCallbackClaim(q) || ssoSAMLIDPConfirmationClaim(q) || ssoEnterpriseGrantRefreshClaim(q) || ssoSAMLLogoutRelayIssueClaim(q)) && expectedProfile != 4 {
		return preparationReservation{}, invalidPreparation()
	}
	if !validJournalInput(ctx, tx, q, owner, lease) || (d != claimNew && d != claimReplay) {
		return preparationReservation{}, invalidPreparation()
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	if d == claimNew {
		journal, err := reserveJournal(ctx, tx, q, d, owner, lease)
		if err != nil {
			return preparationReservation{}, err
		}
		tag, err := tx.Exec(ctx, `UPDATE identity.commands SET preparation_profile=$4 WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND preparation_profile IS NULL AND command_plan IS NULL`, id, string(q.tenant), q.purpose, expectedProfile)
		if err != nil {
			return preparationReservation{}, readFailure(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return preparationReservation{}, identity.ConflictError{}
		}
		return preparationReservation{journal: journal, generate: true}, nil
	}
	var profile *int16
	var started, provenance *string
	var output, plan []byte
	var state, generation, attempt string
	var until time.Time
	err := tx.QueryRow(ctx, `SELECT preparation_profile,preparation_started_generation::text,preparation_ciphertext_generation::text,preparation_ciphertext,command_plan,state,generation::text,attempt::text,lease_until
FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 FOR UPDATE`, id, string(q.tenant), q.purpose).Scan(&profile, &started, &provenance, &output, &plan, &state, &generation, &attempt, &until)
	if err != nil {
		return preparationReservation{}, readFailure(ctx, err)
	}
	// A journaled pre-start risk refusal of an allowlisted request froze only
	// its declared plan, so its non-retained profile replays it as well.
	deniedBeforeGeneration := (expectedProfile >= 3 || expectedProfile == 2 && q.feature != nil && deniableOperation(*q.feature)) && state == "aborted" && started == nil
	// Terminal RP starts and prepared root account changes erase temporary
	// encrypted secrets while preserving the original start/declaration/plan.
	// reserveJournal below still validates the exact original persisted receipt;
	// this exception never admits pending/missing output or regeneration.
	preparedLink := expectedProfile == 5 && q.purpose == "identity.account.link-token" && q.feature == nil
	preparedUnlink := expectedProfile == 6 && q.purpose == "identity.account.unlink" && q.feature == nil
	preparedRefresh := (expectedProfile == 2 || expectedProfile == 4) && oauthProviderRefreshPreparationClaim(q)
	erasureProfile := expectedProfile <= 4 && oauthRPInitiationClaim(q) || preparedLink || preparedUnlink || preparedRefresh ||
		(expectedProfile == 3 || expectedProfile == 4) && oauthRPReauthenticationClaim(q) ||
		expectedProfile == 4 && (oneTapStartClaim(q) || oneTapCallbackClaim(q) || oauthProxyForwardClaim(q) || oauthProxyStartClaim(q) || ssoEnterpriseStartClaim(q) || ssoEnterpriseCallbackClaim(q) || ssoEnterpriseGrantRefreshClaim(q) || ssoSAMLLogoutRelayIssueClaim(q))
	erasedOutput := erasureProfile && (state == "committed" || state == "aborted") && started != nil && output == nil && provenance == nil
	if state == "committed" && profile != nil && *profile == expectedProfile && plan != nil && started != nil && output == nil && provenance == nil {
		switch {
		case q.purpose == signupOutputPurpose && expectedProfile <= 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedSignupOutputSQL, q.tenant, id)
		case q.purpose == passwordChangeOutputPurpose && passwordChangePreparedProfile(expectedProfile):
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedPasswordChangeOutputSQL, q.tenant, id)
		case q.purpose == passwordResetRequestOutputPurpose && q.feature != nil && passwordResetRequestOperation(*q.feature) &&
			(expectedProfile == 2 || expectedProfile == 4):
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedPasswordResetRequestOutputSQL, q.tenant, id)
		case q.feature != nil && *q.feature == recoveryRegenerationOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedRecoveryRegenerationOutputSQL, q.tenant, id)
		case q.feature != nil && *q.feature == totpURIOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedTOTPURIOutputSQL, q.tenant, id)
		case q.feature != nil && *q.feature == totpStepUpOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedTOTPStepUpOutputSQL, q.tenant, id)
		case q.feature != nil && (*q.feature == otpActiveOutputOperation(false) || *q.feature == otpActiveOutputOperation(true)) && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedOTPActiveOutputSQL, q.tenant, id)
		case q.feature != nil && *q.feature == trustedDeviceRevokeOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedTrustedDeviceRevokeOutputSQL, q.tenant, id)
		case q.feature != nil && *q.feature == otpEnrollmentSendOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedOTPEnrollmentSendOutputSQL, q.tenant, id)
		case q.feature != nil && *q.feature == otpEnrollmentConfirmationOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedOTPEnrollmentConfirmationOutputSQL, q.tenant, id)
		case q.feature != nil && *q.feature == mfaReplacementOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedTOTPReplacementOutputSQL, q.tenant, id)
			if err == nil && !erasedOutput {
				erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedOTPReplacementOutputSQL, q.tenant, id)
			}
		case q.feature != nil && *q.feature == totpEnrollmentOutputOperation() && expectedProfile == 4:
			erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedTOTPEnrollmentOutputSQL, q.tenant, id)
			if err == nil && !erasedOutput {
				erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedOTPEnrollmentOutputSQL, q.tenant, id)
			}
		}
		if err != nil {
			return preparationReservation{}, err
		}
	}
	if state == "aborted" && expectedProfile == 4 && profile != nil && *profile == expectedProfile &&
		q.feature != nil && *q.feature == totpEnrollmentOutputOperation() && plan != nil && started != nil && output == nil && provenance == nil {
		// A native disposal marker allows only terminal recovery. The journal
		// still validates the original denied receipt and never generates output.
		erasedOutput, err = hasErasedPasswordOutput(ctx, tx, readErasedTOTPAbortedEnrollmentOutputSQL, q.tenant, id)
		if err != nil {
			return preparationReservation{}, err
		}
	}
	if profile == nil || *profile != expectedProfile || plan != nil && output == nil && !deniedBeforeGeneration && !erasedOutput || !postgresExactTime(until) {
		return preparationReservation{}, identity.ConflictError{}
	}
	gen, err := strconv.ParseUint(generation, 10, 64)
	if err != nil || gen == 0 {
		return preparationReservation{}, identity.UnavailableError{}
	}
	tries, err := strconv.ParseUint(attempt, 10, 64)
	if err != nil || tries < gen {
		return preparationReservation{}, identity.UnavailableError{}
	}
	var original uint64
	if started != nil {
		original, err = strconv.ParseUint(*started, 10, 64)
		if err != nil || original == 0 || original > gen {
			return preparationReservation{}, identity.UnavailableError{}
		}
	}
	if output != nil {
		if original == 0 || provenance == nil || len(output) < 1 || len(output) > maximumPreparationCiphertext {
			return preparationReservation{}, identity.UnavailableError{}
		}
		v, err := strconv.ParseUint(*provenance, 10, 64)
		if err != nil || v != original {
			return preparationReservation{}, identity.UnavailableError{}
		}
	} else if provenance != nil {
		return preparationReservation{}, identity.UnavailableError{}
	}
	if state == "pending" && original != 0 && output == nil {
		// Once marked, even an expired abandoned owner may have generated output.
		// Do not advance the generation, disclose partial custody or renew it.
		return preparationReservation{journal: journalReservation{disposition: journalBusy, generation: gen, attempt: tries, retryAfter: time.Minute}}, nil
	}
	journal, err := reserveJournal(ctx, tx, q, d, owner, lease)
	if err != nil {
		return preparationReservation{}, err
	}
	r := preparationReservation{journal: journal}
	if journal.disposition == journalOwned {
		r.generate = original == 0
		if !r.generate {
			r.output, r.outputGeneration = bytes.Clone(output), original
		}
	}
	return r, nil
}

const maximumPreparationCiphertext = 1 << 20

// startJournalPreparation durably fences entropy before it is invoked outside
// the transaction. Even the same live owner cannot start twice. A lost commit
// acknowledgement never authorizes generation; retry must observe the journal.
func startJournalPreparation(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte) error {
	if err := lockPreparationOwner(ctx, tx, q, r, owner); err != nil {
		return err
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	tag, err := tx.Exec(ctx, `UPDATE identity.commands SET preparation_started_generation=generation WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND preparation_started_generation IS NULL AND preparation_ciphertext IS NULL`, id, string(q.tenant), q.purpose)
	if err != nil {
		return readFailure(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// retainJournalPreparation accepts only the original marked live generation.
// An exact retry can acknowledge the same bytes; it cannot replace them.
// Takeover owns resumption of retained output, not creation of a new output.
func retainJournalPreparation(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte, ciphertext []byte) error {
	if len(ciphertext) < 1 || len(ciphertext) > maximumPreparationCiphertext {
		return invalidPreparation()
	}
	if err := lockPreparationOwner(ctx, tx, q, r, owner); err != nil {
		return err
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var started *string
	var stored []byte
	if err := tx.QueryRow(ctx, `SELECT preparation_started_generation::text,preparation_ciphertext FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, id, string(q.tenant), q.purpose).Scan(&started, &stored); err != nil {
		return readFailure(ctx, err)
	}
	if started == nil || *started != strconv.FormatUint(r.generation, 10) {
		return identity.ConflictError{}
	}
	if stored != nil {
		if !bytes.Equal(stored, ciphertext) {
			return identity.ConflictError{}
		}
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE identity.commands SET preparation_ciphertext=$4,preparation_ciphertext_generation=generation WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND preparation_ciphertext IS NULL`, id, string(q.tenant), q.purpose, ciphertext)
	if err != nil {
		return readFailure(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func lockPreparationOwner(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte) error {
	if !validJournalInput(ctx, tx, q, owner, time.Microsecond) || r.disposition != journalOwned || r.generation == 0 {
		return invalidPreparation()
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var matched bool
	var until time.Time
	// Read time after the row lock, never before a competing transaction wait.
	err := tx.QueryRow(ctx, `SELECT state='pending' AND generation=$4::numeric AND lease_owner=$5 AND preparation_profile IN (1,2,3,4,5,6) AND command_plan IS NULL,lease_until FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 FOR UPDATE`, id, string(q.tenant), q.purpose, strconv.FormatUint(r.generation, 10), owner[:]).Scan(&matched, &until)
	if err != nil {
		return readFailure(ctx, err)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return readFailure(ctx, err)
	}
	if !matched || !until.After(now) {
		return identity.ConflictError{}
	}
	return nil
}

func invalidPreparation() error { return identity.InvalidInputError{Field: "command_preparation"} }
