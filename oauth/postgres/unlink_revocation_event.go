package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

const providerUnlinkTopic = "social_provider.unlinked.v1"

type providerUnlinkEvent struct {
	Profile       string             `json:"profile"`
	ID            string             `json:"id"`
	CommandID     identity.CommandID `json:"command_id"`
	TenantID      identity.TenantID  `json:"tenant_id"`
	UserID        identity.UserID    `json:"user_id"`
	OperationID   string             `json:"operation_id"`
	EventType     string             `json:"event_type"`
	EventIndex    *uint16            `json:"event_index"`
	SubjectType   string             `json:"subject_type"`
	SubjectID     identity.AccountID `json:"subject_id"`
	BeforeVersion string             `json:"before_version"`
	AfterVersion  string             `json:"after_version"`
	OccurredAt    string             `json:"occurred_at"`
}

func (s *UnlinkService) providerUnlinkEventScope(ctx context.Context, envelope outbox.Envelope) (unlinkRevocationScope, error) {
	scope, index, digest, err := decodeProviderUnlinkEnvelope(envelope)
	if err != nil {
		return unlinkRevocationScope{}, err
	}
	id, err := base64.RawURLEncoding.DecodeString(string(scope.CommandID))
	if err != nil || len(id) != 16 {
		return unlinkRevocationScope{}, identity.ForbiddenError{}
	}
	work, cancel := context.WithTimeout(ctx, s.link.config().MaximumDuration)
	defer cancel()
	var bound bool
	if err := s.link.pool.Raw().QueryRow(work, `SELECT EXISTS(SELECT 1 FROM public.identity_outbox_bindings
WHERE effect_id=$1 AND tenant_id=$2 AND command_id=$3 AND event_index=$4 AND canonical_sha256=$5)`,
		envelope.ID, string(scope.TenantID), id, int32(index), digest[:]).Scan(&bound); err != nil {
		return unlinkRevocationScope{}, rpTokenVaultFailure(work, true)
	}
	if !bound {
		return unlinkRevocationScope{}, identity.ForbiddenError{}
	}
	return scope, nil
}

func decodeProviderUnlinkEnvelope(envelope outbox.Envelope) (unlinkRevocationScope, uint16, [32]byte, error) {
	deny := func() (unlinkRevocationScope, uint16, [32]byte, error) {
		return unlinkRevocationScope{}, 0, [32]byte{}, identity.ForbiddenError{}
	}
	if envelope.Topic != providerUnlinkTopic || envelope.PayloadVersion != 1 || len(envelope.ID) != 64 ||
		envelope.IdempotencyKey != envelope.ID || len(envelope.Payload) < 1 || len(envelope.Payload) > 4096 || len(envelope.Metadata) != 2 || len(envelope.OrderingKey) != 64 {
		return deny()
	}
	var event providerUnlinkEvent
	if decodeRPOutput(envelope.Payload, &event) != nil || event.Profile != "identity-lifecycle-v1" || event.EventType != envelope.Topic ||
		event.ID != envelope.ID || event.EventIndex == nil || event.OperationID != accountUnlinkOperation || event.SubjectType != "account" ||
		envelope.Metadata["identity.command_id"] != string(event.CommandID) || envelope.Metadata["identity.tenant_id"] != string(event.TenantID) {
		return deny()
	}
	if _, err := identity.ParseCommandID(string(event.CommandID)); err != nil {
		return deny()
	}
	if _, err := identity.ParseIdentifierID(string(event.TenantID)); err != nil {
		return deny()
	}
	if _, err := identity.ParseIdentifierID(string(event.UserID)); err != nil {
		return deny()
	}
	if _, err := identity.ParseAccountID(string(event.SubjectID)); err != nil {
		return deny()
	}
	before, beforeErr := strconv.ParseUint(event.BeforeVersion, 10, 64)
	after, afterErr := strconv.ParseUint(event.AfterVersion, 10, 64)
	if beforeErr != nil || afterErr != nil || before == 0 || after == 0 || after != before+1 {
		return deny()
	}
	occurred, err := time.Parse(time.RFC3339Nano, event.OccurredAt)
	if err != nil || !rpUTCTime(occurred) || !envelope.CreatedAt.Equal(occurred) {
		return deny()
	}
	// Restore only the known insertion values of relay-mutable fields. The
	// primary binding digest then authenticates every original envelope byte.
	envelope.Attempts, envelope.AvailableAt, envelope.CreatedAt = 0, occurred, occurred
	digest := sha256.Sum256(envelope.CanonicalJSON())
	scope := unlinkRevocationScope{TenantID: event.TenantID, UserID: event.UserID, AccountID: event.SubjectID, CommandID: event.CommandID, BeforeVersion: before, AfterVersion: after}
	return scope, *event.EventIndex, digest, nil
}
