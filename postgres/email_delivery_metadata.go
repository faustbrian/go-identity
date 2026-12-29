package postgres

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// EmailDeliveryMetadataSource is a trusted native reader, not request input or
// permission to send. The original export Work supplies its exact scope and
// only fixed bounded retained-intent/attempt reads. It must not invoke providers,
// return addresses/bodies/credentials/diagnostics or retain the borrowed Work.
// Every selected intent's status must be monotonic and retained membership must
// never shrink: unavailable/erased original correlation is an error, not an
// omitted row. Exported attempt changes must advance that intent's status.
type EmailDeliveryMetadataSource interface {
	CaptureEmailDeliveryMetadata(context.Context, EmailDeliveryMetadataReadWork) (EmailDeliveryMetadata, error)
}

// EmailDeliveryMetadata binds this exact source response to its original
// authenticated subject. The combined consumer independently validates scope,
// closed fields, bounds and the overflow-checked retained status frontier.
type EmailDeliveryMetadata struct {
	TenantID  identity.TenantID             `json:"-"`
	SubjectID identity.UserID               `json:"-"`
	Intents   []EmailDeliveryIntentMetadata `json:"delivery_history"`
}

// EmailDeliveryIntentMetadata contains only original local durability metadata.
// LocalState is the retained queue state; "confirmed" is not by itself proof
// of provider delivery. Each completed attempt has its separate closed outcome.
type EmailDeliveryIntentMetadata struct {
	IntentID      string                         `json:"intent_id"`
	CommandID     identity.CommandID             `json:"command_id"`
	Purpose       string                         `json:"purpose"`
	LocalState    string                         `json:"local_state"`
	StatusVersion uint64                         `json:"status_version"`
	CreatedAt     time.Time                      `json:"created_at"`
	ExpiresAt     time.Time                      `json:"expires_at"`
	Attempts      []EmailDeliveryAttemptMetadata `json:"attempts"`
	// CommandPurpose is the original command purpose, checked against
	// EmailDeliveryMetadataPurposes and never exported. Empty admits only the
	// two native email purposes, as before generic enqueues were exported.
	CommandPurpose string `json:"-"`
}

// EmailDeliveryAttemptMetadata excludes worker identity, provider reference,
// receipts, lease ownership and all provider diagnostics. In-progress attempts
// have no completion timestamp and use the explicit "in-progress" outcome.
type EmailDeliveryAttemptMetadata struct {
	Generation  uint32     `json:"generation"`
	Number      uint8      `json:"attempt_number"`
	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Outcome     string     `json:"outcome"`
}

// These profile bounds are read in pages and staged in chunks within the
// serial Work read/chunk budgets. A sentinel detects overflow; neither native
// reader nor consumer may truncate.
const (
	MaximumEmailDeliveryMetadataIntents  = 4096
	MaximumEmailDeliveryMetadataAttempts = 8192
)

// emailDeliveryMetadataPage is the direct candidate page size; each page stays
// within one Work.Query result (256 rows, 1 MiB).
const emailDeliveryMetadataPage = 128

// emailDeliveryMetadataLimits is what the reader enforces. It always equals
// the constants above; only in-package tests lower it, and they restore it.
var emailDeliveryMetadataLimits = struct{ page, intents, attempts int }{emailDeliveryMetadataPage, MaximumEmailDeliveryMetadataIntents, MaximumEmailDeliveryMetadataAttempts}

func (EmailDeliveryMetadata) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeliveryMetadata(redacted)"))
}
func (EmailDeliveryIntentMetadata) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailDeliveryIntentMetadata(redacted)"))
}

func emailDeliveryCombinedPosition(lifecycle, delivery uint64) (uint64, error) {
	// The native lifecycle frontier and every retained delivery status only
	// increase. Intents cannot be deleted/rebound; payload erasure updates their
	// status, not membership. Their checked sum therefore cannot alias an older
	// cut after any selected change (see the native immutable/status triggers).
	if lifecycle == 0 || math.MaxUint64-lifecycle < delivery {
		return 0, identity.UnavailableError{}
	}
	return lifecycle + delivery, nil
}

func emailDeliveryMetadataPosition(tenant identity.TenantID, user identity.UserID, m EmailDeliveryMetadata) (uint64, error) {
	invalid := identity.UnavailableError{}
	if m.TenantID != tenant || m.SubjectID != user || len(m.Intents) > emailDeliveryMetadataLimits.intents {
		return 0, invalid
	}
	var position uint64
	attempts := 0
	for index, intent := range m.Intents {
		raw, err := hex.DecodeString(intent.IntentID)
		if err != nil || len(raw) != 32 || len(intent.IntentID) != 64 || hex.EncodeToString(raw) != intent.IntentID || index > 0 && intent.IntentID <= m.Intents[index-1].IntentID {
			return 0, invalid
		}
		if _, err := identity.ParseCommandID(string(intent.CommandID)); err != nil {
			return 0, invalid
		}
		if intent.CommandPurpose == "" && intent.Purpose != "identity.email.verification-request" && intent.Purpose != "identity.email.change-notification" || intent.CommandPurpose != "" && !emailDeliveryMetadataExported(intent.Purpose, intent.CommandPurpose) {
			return 0, invalid
		}
		switch intent.LocalState {
		case "planned", "submitted", "retry-wait", "outcome-unknown", "confirmed", "rejected", "expired", "cancelled", "exhausted", "superseded":
		default:
			return 0, invalid
		}
		if intent.StatusVersion == 0 || math.MaxUint64-position < intent.StatusVersion || !postgresExactTime(intent.CreatedAt) || !postgresExactTime(intent.ExpiresAt) {
			return 0, invalid
		}
		position += intent.StatusVersion
		if len(intent.Attempts) > 10 {
			return 0, invalid
		}
		for j, attempt := range intent.Attempts {
			attempts++
			if attempts > emailDeliveryMetadataLimits.attempts || attempt.Generation == 0 || attempt.Number == 0 || attempt.Number > 10 || !postgresExactTime(attempt.StartedAt) || j > 0 && attempt.Generation <= intent.Attempts[j-1].Generation {
				return 0, invalid
			}
			if attempt.CompletedAt == nil {
				if attempt.Outcome != "in-progress" {
					return 0, invalid
				}
			} else {
				if !postgresExactTime(*attempt.CompletedAt) {
					return 0, invalid
				}
				switch attempt.Outcome {
				case "queued", "accepted", "delivered", "rejected", "bounced", "cancelled", "outcome-unknown", "retry-wait", "expired", "exhausted", "superseded":
				default:
					return 0, invalid
				}
			}
		}
	}
	return position, nil
}
