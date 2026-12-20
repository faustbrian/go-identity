package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// EmailDeletionRetirementConfig copies the existing exact-set email reuse
// policy, but selects only the distinct original deletion consumer contract.
type EmailDeletionRetirementConfig EmailAnonymizationRetirementConfig

// EmailDeletionRetirementDomain owns no transaction or completion authority.
// The original pending deletion confirmation and current hold must be locked
// independently of anonymization before the private directory body can run.
type EmailDeletionRetirementDomain struct {
	selection DeletionConsumerSelection
	policy    identifierMutationPolicy
}

// NewEmailDeletionRetirementDomain validates/copies immutable native policy
// without I/O. Construction and scalar intent fields grant no authority.
func NewEmailDeletionRetirementDomain(c EmailDeletionRetirementConfig) (*EmailDeletionRetirementDomain, error) {
	original, err := NewEmailAnonymizationRetirementDomain(EmailAnonymizationRetirementConfig(c))
	if err != nil {
		return nil, err
	}
	return &EmailDeletionRetirementDomain{selection: DeletionConsumerSelection{ID: "identity/email", Contract: c.ConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion}, policy: original.policy}, nil
}

// EmailDeletionRetirementIntent binds the original confirmation, not request
// command or any earlier anonymization receipt. Snapshot IDs are not grants.
type EmailDeletionRetirementIntent struct {
	Scope               DeletionCascadeScope
	CommandID           identity.CommandID
	ExpectedUserVersion uint64
	PrivacyEpoch        uint64
}

// EmailDeletionRetirementEffect is provisional same-transaction metadata;
// email's distinct deletion checkpoint must commit before exposing completion.
type EmailDeletionRetirementEffect EmailAnonymizationRetirementEffect

// Retire checks the exact original native deletion admission and hold before
// the bounded shared email-only directory effect. It never advances frozen
// identity authority, applies an anonymization grant or closes the cascade.
func (d *EmailDeletionRetirementDomain) Retire(ctx context.Context, tx pgx.Tx, i EmailDeletionRetirementIntent) (EmailDeletionRetirementEffect, error) {
	var zero EmailDeletionRetirementEffect
	if d == nil || ctx == nil || nilQueryDependency(tx) || i.ExpectedUserVersion == 0 || i.PrivacyEpoch == 0 {
		return zero, identity.InvalidInputError{Field: "email_deletion"}
	}
	admission, err := LockDeletionConsumerAdmission(ctx, tx, i.Scope, d.selection)
	if err != nil {
		return zero, err
	}
	if admission.CommandID != i.CommandID || admission.UserVersion != i.ExpectedUserVersion || admission.PrivacyEpoch != i.PrivacyEpoch {
		return zero, identity.ConflictError{}
	}
	if admission.Held {
		return EmailDeletionRetirementEffect{Held: true}, nil
	}
	effect, err := retireExactEmailSet(ctx, tx, d.policy, emailRetirementScope{tenant: i.Scope.TenantID, subject: i.Scope.UserID, command: i.CommandID})
	return EmailDeletionRetirementEffect(effect), err
}

func (EmailDeletionRetirementConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeletionRetirementConfig(redacted)"))
}
func (EmailDeletionRetirementConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_deletion"}
}
func (EmailDeletionRetirementConfig) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_deletion"}
}
func (*EmailDeletionRetirementDomain) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeletionRetirementDomain(redacted)"))
}
func (EmailDeletionRetirementIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeletionRetirementIntent(redacted)"))
}
func (EmailDeletionRetirementEffect) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeletionRetirementEffect(redacted)"))
}
