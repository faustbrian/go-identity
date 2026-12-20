package onetap

import "fmt"

// PromptNotificationMode identifies the browser API whose notification was
// observed. It does not configure GIS or select an authentication policy.
type PromptNotificationMode string

const (
	// PromptNotificationGIS selects the non-FedCM GIS moment notification API.
	PromptNotificationGIS PromptNotificationMode = "gis"
	// PromptNotificationFedCM selects the privacy-reduced FedCM notifications.
	PromptNotificationFedCM PromptNotificationMode = "fedcm"
)

// PromptMoment is the observed UI moment. For a GIS display moment, the browser
// adapter selects Displayed or NotDisplayed using the corresponding GIS predicate.
// FedCM supplies neither display variant; absence is not a failure notification.
type PromptMoment string

const (
	// PromptMomentDisplayed means the non-FedCM prompt is visible.
	PromptMomentDisplayed PromptMoment = "displayed"
	// PromptMomentNotDisplayed means GIS reported the prompt was not displayed.
	PromptMomentNotDisplayed PromptMoment = "not_displayed"
	// PromptMomentSkipped means credential retrieval was skipped.
	PromptMomentSkipped PromptMoment = "skipped"
	// PromptMomentDismissed means retrieval completed or the UI flow was stopped.
	PromptMomentDismissed PromptMoment = "dismissed"
)

// PromptNotification is a borrowed, non-authoritative browser UI observation.
// Reason is the exact GIS reason, not a credential, claims or an error message.
// In FedCM mode omit skipped reasons: the migration contract does not promise
// their availability. Dismissed reasons remain required in either mode.
// Do not use notifications, their ordering, or their absence as authentication,
// cancellation of a committed session, or durable transaction authority.
type PromptNotification struct {
	Mode   PromptNotificationMode
	Moment PromptMoment
	Reason string
}

// PromptOutcome classifies UI only. There is deliberately no authenticated or
// failed-authentication outcome: only the credential callback can establish those.
type PromptOutcome string

const (
	// PromptDisplayed means the prompt is visible, not that anyone signed in.
	PromptDisplayed PromptOutcome = "displayed"
	// PromptUnavailable means GIS reported the prompt could not be displayed.
	PromptUnavailable PromptOutcome = "unavailable"
	// PromptSkipped means UI retrieval stopped without a credential notification.
	PromptSkipped PromptOutcome = "skipped"
	// PromptCredentialReturned means the UI reported credential delivery; the
	// separate callback must still verify CSRF, the original flow and signed token.
	PromptCredentialReturned PromptOutcome = "credential_returned" // #nosec G101 -- fixed public UI outcome, not a credential.
	// PromptCancelled means the application called GIS cancel, not session logout.
	PromptCancelled PromptOutcome = "cancelled"
	// PromptRestarted means GIS reported a restarted credential retrieval flow.
	PromptRestarted PromptOutcome = "restarted"
)

// PromptStatus is a detached, non-secret UI classification with a closed reason.
// Its zero value is invalid. Mutating or decoding it grants no authority; it is
// not accepted as a credential, provider identity or transaction input.
type PromptStatus struct {
	Outcome PromptOutcome `json:"outcome"`
	Reason  string        `json:"reason,omitempty"`
}

// ClassifyPromptNotification validates a closed browser notification without IO,
// allocation proportional to input, or state changes. Unknown, contradictory or
// mode-incompatible signals return zero and redacted InvalidInput. It is safe for
// concurrent calls and does not depend on receiving every browser notification.
func ClassifyPromptNotification(n PromptNotification) (PromptStatus, error) {
	if n.Mode != PromptNotificationGIS && n.Mode != PromptNotificationFedCM {
		return PromptStatus{}, failure(InvalidInput, nil)
	}
	var outcome PromptOutcome
	switch n.Moment {
	case PromptMomentDisplayed:
		if n.Mode == PromptNotificationGIS && n.Reason == "" {
			outcome = PromptDisplayed
		}
	case PromptMomentNotDisplayed:
		if n.Mode == PromptNotificationGIS {
			switch n.Reason {
			case "browser_not_supported", "invalid_client", "missing_client_id", "opt_out_or_no_session",
				"secure_http_required", "suppressed_by_user", "unregistered_origin", "unknown_reason":
				outcome = PromptUnavailable
			}
		}
	case PromptMomentSkipped:
		// FedCM migration removes getSkippedReason; never manufacture a reason
		// or infer a user cancellation from an absent/delayed notification.
		if n.Mode == PromptNotificationFedCM {
			if n.Reason == "" {
				outcome = PromptSkipped
			}
		} else {
			switch n.Reason {
			case "auto_cancel", "user_cancel", "tap_outside", "issuing_failed":
				outcome = PromptSkipped
			}
		}
	case PromptMomentDismissed:
		switch n.Reason {
		case "credential_returned":
			outcome = PromptCredentialReturned
		case "cancel_called":
			outcome = PromptCancelled
		case "flow_restarted":
			outcome = PromptRestarted
		}
	}
	if outcome == "" {
		return PromptStatus{}, failure(InvalidInput, nil)
	}
	return PromptStatus{Outcome: outcome, Reason: n.Reason}, nil
}

// Format redacts unvalidated browser input, including unknown reason strings.
func (PromptNotification) Format(s fmt.State, _ rune) { redact(s) }

// MarshalJSON refuses accidental export of unvalidated browser input.
func (PromptNotification) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental export of unvalidated browser input.
func (PromptNotification) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }
