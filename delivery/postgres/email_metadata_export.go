package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type emailDeliveryMetadataSource struct {
	deployment string
	channels   map[emailTemplateKey]delivery.Channel
}

type emailTemplateKey struct {
	id      string
	version uint64
}

var _ kernel.EmailDeliveryMetadataSource = (*emailDeliveryMetadataSource)(nil)

// NewEmailDeliveryMetadataSource selects the purposes in
// kernel.EmailDeliveryMetadataPurposes in this immutable deployment. It starts
// no work and borrows no pool: all reads use the original export transaction's
// closed metadata capability. Install EmailExportSubjectIndexMigrationSource
// and the native status history first. It neither decrypts custody nor grants
// send/status/retention authority.
//
// templates is the deployment's delivery template catalog. Four producers send
// by email or SMS without retaining the channel: generic enqueue
// (identity.delivery.enqueue, intents enqueued for the user, keyed by subject
// rather than recipient), admin MFA recovery
// (identity.admin.mfa-recovery-issue) and OTP sends (identity.otp.send and
// identity.mfa.otp-send). Each retains only its template ID and version, so
// its channel is read from the catalog: email templates are exported, SMS
// templates are excluded, and an intent whose template version is not in the
// catalog makes the export unavailable rather than silently omitting it.
// Excluded SMS intents still count toward
// kernel.MaximumEmailDeliveryMetadataIntents, because the bound applies to the
// candidate read before channels are known. Every template version those four
// producers ever used must therefore stay in the catalog for as long as intent
// metadata is retained. One ID and version must name one channel across
// locales.
//
// Reset and magic-link emails bind through the one-use capability their own
// request issued to the user. The export holds those capability rows FOR
// SHARE, so the user's own consume, finalize or supersede of such a link
// waits for a running export, at most the export coordinator's
// MaximumDuration, or fails at its own shorter deadline.
func NewEmailDeliveryMetadataSource(deployment string, templates []delivery.Template) (*emailDeliveryMetadataSource, error) {
	if !safeID(deployment, false) || len(templates) == 0 {
		return nil, delivery.ErrInvalidInput
	}
	channels := make(map[emailTemplateKey]delivery.Channel, len(templates))
	for _, t := range templates {
		key := emailTemplateKey{t.ID, t.Version}
		if !safeID(t.ID, false) || t.Version == 0 || t.Channel != delivery.ChannelEmail && t.Channel != delivery.ChannelSMS {
			return nil, delivery.ErrInvalidInput
		}
		if known, ok := channels[key]; ok && known != t.Channel {
			return nil, delivery.ErrInvalidInput
		}
		channels[key] = t.Channel
	}
	return &emailDeliveryMetadataSource{deployment: deployment, channels: channels}, nil
}
func (*emailDeliveryMetadataSource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.emailDeliveryMetadataSource(redacted)"))
}

func (s *emailDeliveryMetadataSource) CaptureEmailDeliveryMetadata(ctx context.Context, w kernel.EmailDeliveryMetadataReadWork) (kernel.EmailDeliveryMetadata, error) {
	var zero kernel.EmailDeliveryMetadata
	if s == nil || ctx == nil {
		return zero, delivery.ErrInvalidInput
	}
	tenant, user, err := w.Scope()
	if err != nil {
		return zero, err
	}
	rows, err := w.ReadIntents(ctx, s.deployment)
	if err != nil {
		return zero, err
	}
	result := kernel.EmailDeliveryMetadata{TenantID: tenant, SubjectID: user, Intents: make([]kernel.EmailDeliveryIntentMetadata, 0, len(rows))}
	for _, row := range rows {
		binding, err := validateEmailMetadataIntent(s.deployment, tenant, user, row)
		clear(row.BindingAAD)
		if err != nil {
			return zero, err
		}
		if export, err := s.sentByEmail(binding); err != nil {
			return zero, err
		} else if !export {
			continue
		}
		result.Intents = append(result.Intents, kernel.EmailDeliveryIntentMetadata{IntentID: row.IntentID, CommandID: binding.Command.CommandID, CommandPurpose: binding.Command.OperationID, Purpose: row.Purpose, LocalState: row.LocalState, StatusVersion: row.StatusVersion, CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt, Attempts: []kernel.EmailDeliveryAttemptMetadata{}})
	}
	// Attempts are read in batches of intents, one statement per batch.
	total := 0
	for start := 0; start < len(result.Intents); start += kernel.MaximumEmailDeliveryMetadataAttemptBatch {
		batch := result.Intents[start:min(start+kernel.MaximumEmailDeliveryMetadataAttemptBatch, len(result.Intents))]
		ids := make([]string, len(batch))
		for i, item := range batch {
			ids[i] = item.IntentID
		}
		attempts, err := w.ReadAttemptsFor(ctx, ids)
		if err != nil {
			return zero, err
		}
		for i := range batch {
			item := &batch[i]
			for _, attempt := range attempts[item.IntentID] {
				total++
				if total > kernel.MaximumEmailDeliveryMetadataAttempts {
					return zero, delivery.ErrUnavailable
				}
				outcome := "in-progress"
				if attempt.Outcome != nil {
					outcome, err = emailMetadataAttemptOutcome(*attempt.Outcome)
					if err != nil {
						return zero, err
					}
				}
				if (attempt.Outcome == nil) != (attempt.CompletedAt == nil) {
					return zero, delivery.ErrUnavailable
				}
				item.Attempts = append(item.Attempts, kernel.EmailDeliveryAttemptMetadata{Generation: attempt.Generation, Number: attempt.Number, StartedAt: attempt.StartedAt, CompletedAt: attempt.CompletedAt, Outcome: outcome})
			}
		}
	}
	return result, nil
}

// catalogChannelOperations are the producers that send by email or SMS
// without retaining the channel; their channel comes from the catalog.
var catalogChannelOperations = map[string]bool{"identity.delivery.enqueue": true, "identity.admin.mfa-recovery-issue": true, "identity.otp.send": true, "identity.mfa.otp-send": true}

// sentByEmail reports whether an intent was sent by email. Native email-only
// owners always are; a catalog-channel producer's channel comes from its
// retained template version, and a version missing from the catalog is
// unavailable.
func (s *emailDeliveryMetadataSource) sentByEmail(b payloadBinding) (bool, error) {
	if !catalogChannelOperations[b.Command.OperationID] {
		return true, nil
	}
	channel, known := s.channels[emailTemplateKey{b.Intent.TemplateID, uint64(b.Intent.TemplateVersion)}]
	if !known {
		return false, delivery.ErrUnavailable
	}
	return channel == delivery.ChannelEmail, nil
}

// Like the native public metadata/status reader, this validates retained
// immutable binding metadata without reopening an erased payload. The original
// command FK/commit and row-immutability rules remain the durable authority.
// Exact owned operations follow kernel.EmailDeliveryMetadataPurposes and use
// the Email channel at original production; the classification guard test
// names every producer still outside that table.
func validateEmailMetadataIntent(deployment string, tenant identity.TenantID, user identity.UserID, row kernel.EmailDeliveryMetadataIntentRead) (payloadBinding, error) {
	var zero payloadBinding
	b, err := decodeBinding(row.BindingAAD)
	if err != nil || b.Deployment != deployment || b.Command.TenantID != tenant || b.Intent.EffectID != row.IntentID || b.Intent.Purpose != row.Purpose || b.Intent.SubjectID != row.SubjectID || b.Command.OperationID != row.CommandPurpose || int32(b.Intent.EffectIndex) != row.EffectIndex || !b.Intent.ExpiresAt.Equal(row.ExpiresAt) || b.NoOpEquivalent || row.StatusVersion == 0 || row.CommandState == nil || *row.CommandState != "committed" {
		return zero, delivery.ErrUnavailable
	}
	key, err := base64.RawURLEncoding.DecodeString(string(b.Command.CommandID))
	if err != nil || len(key) != 16 || !bytes.Equal(key, row.CommandKey) {
		return zero, delivery.ErrUnavailable
	}
	if row.OTPOrigin {
		// A pre-auth OTP send the kernel bound through the OTP store's
		// delivery origin, recorded from the resolved recipient at issue.
		if b.Command.AnonymousFlowID == "" || b.Command.UserID != "" || b.Intent.SubjectID != b.Command.AnonymousFlowID || b.Intent.EffectIndex != 0 || !exportedEmailPurpose(b.Intent.Purpose, b.Command.OperationID, kernel.EmailDeliveryMetadataOTPOrigin) {
			return zero, delivery.ErrUnavailable
		}
		return b, nil
	}
	if row.OriginCapabilityPurpose != "" {
		// A pre-auth reset or magic link, bound by the kernel through the
		// one-use capability of this purpose its command issued to the user.
		if b.Command.AnonymousFlowID == "" || b.Command.UserID != "" || b.Intent.SubjectID != b.Command.AnonymousFlowID || b.Intent.EffectIndex != 0 || !exportedEmailPurpose(b.Intent.Purpose, b.Command.OperationID, kernel.EmailDeliveryMetadataOriginCapability) || !originCapabilityFor(b.Command.OperationID, row.OriginCapabilityPurpose) {
			return zero, delivery.ErrUnavailable
		}
		return b, nil
	}
	if b.Command.AnonymousFlowID != "" {
		if b.Command.UserID != "" || b.Intent.SubjectID != b.Command.AnonymousFlowID || b.Intent.EffectIndex != 0 || !exportedEmailPurpose(b.Intent.Purpose, b.Command.OperationID, kernel.EmailDeliveryMetadataSignupBirth) || b.Command.CommandID != row.BirthCommand || row.RegistrationUserID == nil || *row.RegistrationUserID != string(user) || row.RegistrationAcceptedOnly == nil || *row.RegistrationAcceptedOnly {
			return zero, delivery.ErrUnavailable
		}
		return b, nil
	}
	if b.Command.UserID != user || b.Intent.SubjectID != string(user) {
		return zero, delivery.ErrNotFound
	}
	if !exportedEmailPurpose(b.Intent.Purpose, b.Command.OperationID, kernel.EmailDeliveryMetadataDirect) && !exportedEmailPurpose(b.Intent.Purpose, b.Command.OperationID, kernel.EmailDeliveryMetadataGenericEnqueue) {
		return zero, delivery.ErrUnavailable
	}
	return b, nil
}

// originCapabilityFor reports whether the closed table binds command through
// a capability of purpose.
func originCapabilityFor(command, purpose string) bool {
	for _, p := range exportedEmailPurposes {
		if p.Binding == kernel.EmailDeliveryMetadataOriginCapability && p.CapabilityPurpose == purpose && slices.Contains(p.CommandPurposes, command) {
			return true
		}
	}
	return false
}

// exportedEmailPurposes is the kernel's closed export table, read once.
var exportedEmailPurposes = kernel.EmailDeliveryMetadataPurposes()

// exportedEmailPurpose reports whether the export selects intent purpose from
// command purpose under binding.
func exportedEmailPurpose(purpose, command string, binding kernel.EmailDeliveryMetadataBinding) bool {
	for _, p := range exportedEmailPurposes {
		if p.Binding == binding && (p.Purpose == purpose || p.Purpose == "" && purpose != "") && slices.Contains(p.CommandPurposes, command) {
			return true
		}
	}
	return false
}

func emailMetadataAttemptOutcome(value int16) (string, error) {
	switch delivery.DeliveryState(value) {
	case delivery.StateQueued:
		return "queued", nil
	case delivery.StateAccepted:
		return "accepted", nil
	case delivery.StateDelivered:
		return "delivered", nil
	case delivery.StateRejected:
		return "rejected", nil
	case delivery.StateBounced:
		return "bounced", nil
	case delivery.StateCancelled:
		return "cancelled", nil
	case delivery.StateOutcomeUnknown:
		return "outcome-unknown", nil
	case delivery.StateRetryWait:
		return "retry-wait", nil
	case delivery.StateExpired:
		return "expired", nil
	case delivery.StateExhausted:
		return "exhausted", nil
	case delivery.StateSuperseded:
		return "superseded", nil
	case delivery.StateAttempting, delivery.StateTransientFailure:
		return "", delivery.ErrUnavailable
	default:
		return "", delivery.ErrUnavailable
	}
}
