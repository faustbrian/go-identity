package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordMFAOrigin lends the committed journal's non-final
// password challenge association. A held result contains no binding or plan.
// The association grants no capability, authentication or result access.
type UserAnonymizePasswordMFAOrigin struct {
	Binding identity.CommandBinding
	Plan    MFAContinuationPlan
	Held    bool
}

func (UserAnonymizePasswordMFAOrigin) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordMFAOrigin(redacted)"))
}

func (UserAnonymizePasswordMFAOrigin) MarshalJSON() ([]byte, error) { return nil, invalidPlan() }

// ReadUserAnonymizePasswordMFAOrigin borrows the writer's primary transaction.
// It locks the exact pending password-consumer admission, observes the current
// hold and reads only one pre-existing committed command. The password and MFA
// owners must independently verify the signed primary and its continuation
// before any erasure. The caller retains the locks and owns commit/rollback.
func ReadUserAnonymizePasswordMFAOrigin(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, original identity.CommandID) (UserAnonymizePasswordMFAOrigin, error) {
	var zero UserAnonymizePasswordMFAOrigin
	_, commandErr := identity.ParseCommandID(string(original))
	if ctx == nil || nilQueryDependency(tx) || selection.ID != passwordOutputConsumer || commandErr != nil {
		return zero, identity.InvalidInputError{Field: "user_anonymize_password_mfa_origin"}
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(bounded, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizePasswordMFAOrigin{Held: true}, nil
	}

	// ParseCommandID has already checked the exact canonical 16-byte form.
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil {
		return zero, identity.InvalidInputError{Field: "user_anonymize_password_mfa_origin"}
	}
	var purpose string
	var claim, fingerprint, encoded []byte
	defer func() { clear(claim); clear(fingerprint); clear(encoded) }()
	err = tx.QueryRow(bounded, readUserAnonymizePasswordMFAOriginSQL, string(scope.TenantID), key).Scan(&purpose, &claim, &fingerprint, &encoded)
	if errors.Is(err, pgx.ErrNoRows) && bounded.Err() == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || bounded.Err() != nil {
		return zero, readFailure(bounded, err)
	}
	origin, err := decodeUserAnonymizePasswordMFAOrigin(scope, original, purpose, claim, fingerprint, encoded)
	if bounded.Err() != nil {
		return zero, readFailure(bounded, bounded.Err())
	}
	return origin, err
}

func decodeUserAnonymizePasswordMFAOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, purpose string, claim, fingerprint, encoded []byte) (UserAnonymizePasswordMFAOrigin, error) {
	var zero UserAnonymizePasswordMFAOrigin
	if passwordMFAOrigin(purpose) == "" || len(fingerprint) != 32 || len(encoded) == 0 || len(encoded) > 65536 {
		return zero, identity.ConflictError{}
	}
	binding, operation, err := decodeObservedScope(claim)
	if err != nil || operation == nil || !passwordSigninOperation(*operation) || binding.OperationID != purpose ||
		binding.TenantID != scope.TenantID || binding.CommandID != original || binding.PolicyVersion == 0 {
		return zero, identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(fingerprint), encoded)
	if err != nil || !passwordMFAOperation(plan) || plan.Feature.Operation != *operation || plan.MFAContinuation == nil || plan.CapabilityIssuance == nil {
		return zero, identity.ConflictError{}
	}
	if plan.MFAContinuation.UserID != scope.UserID || plan.MFAContinuation.PolicyVersion != binding.PolicyVersion {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizePasswordMFAOrigin{Binding: binding, Plan: *plan.MFAContinuation}, nil
}

// The permanent global claim is keyed by command ID. Only the exact tenant
// and its committed scoped row can witness the admitted subject's origin.
const readUserAnonymizePasswordMFAOriginSQL = `SELECT c.purpose,c.safe_fields,c.fingerprint,
 CASE WHEN octet_length(j.command_plan) BETWEEN 1 AND 65536 THEN j.command_plan END
 FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id,tenant_id,purpose)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND NOT c.retired
 AND c.purpose IN('identity.password.signin','identity.username.signin','identity.phone.password-signin')
 AND j.state='committed' AND j.terminal_class='committed'`
