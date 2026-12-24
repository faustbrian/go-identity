package postgres

import (
	"context"
	"encoding/base64"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Erasure belongs to the successful callback's original Work, after the
// capability owner provisionally consumed the exact authenticated grant.
// The caller must propagate any error so all callback effects roll back.
func (s *OneTapStartService) eraseOneTapCallbackGrant(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, grant oneTapVerifiedCallbackGrant) error {
	if ctx == nil || s == nil || s.config == nil {
		return identity.InvalidInputError{Field: "oauth_onetap_callback_grant"}
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	callback, err := oneTapCallbackBinding(grant.Original)
	if err != nil {
		return err
	}
	consumption, err := w.OneTapCallbackConsumption(owner)
	if err != nil {
		return err
	}
	if consumption.Command != callback || consumption.Plan != grant.Grant ||
		grant.CiphertextDigest == ([32]byte{}) || !rpUTCTime(grant.IssuedAt) || grant.IssuedAt.Nanosecond() != 0 ||
		!grant.Grant.ExpiresAt.Equal(grant.IssuedAt.Add(5*time.Minute)) {
		return identity.ForbiddenError{}
	}
	c := s.config()
	if grant.Original.TenantID != c.TenantID || grant.Original.ActorID != c.Issuance.ActorID ||
		grant.Original.PolicyID != c.Issuance.PolicyID || grant.Original.PolicyVersion != c.Issuance.PolicyVersion {
		return identity.ForbiddenError{}
	}
	now := c.Issuance.Clock.Now().UTC()
	if !rpUTCTime(now) || now.Before(grant.IssuedAt) || !now.Before(grant.Grant.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	flow, err := base64.RawURLEncoding.Strict().DecodeString(grant.Original.AnonymousFlowID)
	if err != nil || len(flow) != 16 {
		return identity.ForbiddenError{}
	}
	originalCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(grant.Original.CommandID))
	if err != nil || len(originalCommand) != 16 {
		return identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	database, err := w.DatabaseTime(bounded)
	if err != nil {
		return err
	}
	at, err := oneTapGrantEraseInstant(database, grant.IssuedAt)
	if err != nil {
		return err
	}
	count, err := w.Exec(bounded, oneTapCallbackGrantEraseSQL(c.Schema), string(c.TenantID), flow, originalCommand,
		grant.Original.OperationID, grant.IssuedAt, grant.Grant.ExpiresAt, grant.CiphertextDigest[:], at)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// oneTapGrantEraseInstant returns the instant at which the erasure judges the
// grant on database time. The issuance clock stamped issued_at and checked it
// before this Work, so database time may trail it by at most
// identity.MaximumStampLead. A grant stamped further ahead conflicts, as an
// unmatched erasure does.
func oneTapGrantEraseInstant(database, issued time.Time) (time.Time, error) {
	at, err := identity.DeadlineInstant(database, issued)
	if err != nil {
		return time.Time{}, identity.ConflictError{}
	}
	return at, nil
}

func oneTapCallbackGrantEraseSQL(schema string) string {
	// Keep origin-command equality as a row check so the alternate command
	// uniqueness index cannot replace the original tenant/flow lookup key.
	// $8 is the instant from oneTapGrantEraseInstant: it is never before
	// issued_at, and the deadline is judged at it and at clock_timestamp().
	// erased_at records that instant so erased_at>=issued_at holds while the
	// database clock trails the issuance stamp.
	return `UPDATE ` + rpQuotedSchema(schema) + `.onetap_callback_grants
 SET proof_ciphertext=NULL,erased_at=greatest(pg_catalog.clock_timestamp(),$8::timestamptz)
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_command_id IS NOT DISTINCT FROM $3 AND origin_operation=$4
 AND issued_at=$5 AND expires_at=$6 AND issued_at<=$8::timestamptz
 AND expires_at>$8::timestamptz AND expires_at>pg_catalog.clock_timestamp() AND erased_at IS NULL
 AND pg_catalog.sha256(proof_ciphertext)=$7`
}

// eraseOneTapLinkCallbackGrant erases a signed-in link flow's sealed grant in
// the link callback's Work, after the capability owner provisionally consumed
// that exact grant. Propagate any error so every link effect rolls back.
func (s *OneTapStartService) eraseOneTapLinkCallbackGrant(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, grant oneTapVerifiedCallbackGrant) error {
	if ctx == nil || s == nil || s.config == nil || s.link == nil {
		return identity.InvalidInputError{Field: "oauth_onetap_callback_grant"}
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	callback, err := oneTapLinkCallbackBinding(grant.Original)
	if err != nil {
		return err
	}
	consumption, err := w.OneTapExplicitLinkConsumption(owner)
	if err != nil {
		return err
	}
	if consumption.Command != callback || consumption.Plan != grant.Grant ||
		grant.CiphertextDigest == ([32]byte{}) || !rpUTCTime(grant.IssuedAt) || grant.IssuedAt.Nanosecond() != 0 ||
		!grant.Grant.ExpiresAt.Equal(grant.IssuedAt.Add(5*time.Minute)) {
		return identity.ForbiddenError{}
	}
	c := s.config()
	if grant.Original.TenantID != c.TenantID || grant.Original.PolicyID != c.Issuance.PolicyID || grant.Original.PolicyVersion != c.Issuance.PolicyVersion {
		return identity.ForbiddenError{}
	}
	now := c.Issuance.Clock.Now().UTC()
	if !rpUTCTime(now) || now.Before(grant.IssuedAt) || !now.Before(grant.Grant.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	flow, err := base64.RawURLEncoding.Strict().DecodeString(grant.Original.RecordID)
	if err != nil || len(flow) != 16 {
		return identity.ForbiddenError{}
	}
	originalCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(grant.Original.CommandID))
	if err != nil || len(originalCommand) != 16 {
		return identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	database, err := w.DatabaseTime(bounded)
	if err != nil {
		return err
	}
	at, err := oneTapGrantEraseInstant(database, grant.IssuedAt)
	if err != nil {
		return err
	}
	count, err := w.Exec(bounded, oneTapCallbackGrantEraseSQL(c.Schema), string(c.TenantID), flow, originalCommand,
		grant.Original.OperationID, grant.IssuedAt, grant.Grant.ExpiresAt, grant.CiphertextDigest[:], at)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}
