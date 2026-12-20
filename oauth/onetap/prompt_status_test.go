package onetap_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/oauth/onetap"
)

func TestPromptNotificationSeparatesDismissalFromCredentialVerification(t *testing.T) {
	for _, mode := range []onetap.PromptNotificationMode{onetap.PromptNotificationGIS, onetap.PromptNotificationFedCM} {
		for _, test := range []struct {
			reason  string
			outcome onetap.PromptOutcome
		}{
			{"credential_returned", onetap.PromptCredentialReturned},
			{"cancel_called", onetap.PromptCancelled},
			{"flow_restarted", onetap.PromptRestarted},
		} {
			t.Run(string(mode)+"/"+test.reason, func(t *testing.T) {
				status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{Mode: mode, Moment: onetap.PromptMomentDismissed, Reason: test.reason})
				if err != nil || status.Outcome != test.outcome || status.Reason != test.reason {
					t.Fatal("dismissal did not preserve its UI-only outcome", status, err)
				}
			})
		}
	}
}

func TestPromptNotificationAcceptsLegacyDisplayAndSkipReasons(t *testing.T) {
	for _, reason := range []string{"browser_not_supported", "invalid_client", "missing_client_id", "opt_out_or_no_session", "secure_http_required", "suppressed_by_user", "unregistered_origin", "unknown_reason"} {
		status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentNotDisplayed, Reason: reason})
		if err != nil || status.Outcome != onetap.PromptUnavailable || status.Reason != reason {
			t.Fatal("not-displayed reason was lost", reason, status, err)
		}
	}
	for _, reason := range []string{"auto_cancel", "user_cancel", "tap_outside", "issuing_failed"} {
		status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentSkipped, Reason: reason})
		if err != nil || status.Outcome != onetap.PromptSkipped || status.Reason != reason {
			t.Fatal("skipped reason became authentication failure", reason, status, err)
		}
	}
	status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentDisplayed})
	if err != nil || status.Outcome != onetap.PromptDisplayed || status.Reason != "" {
		t.Fatal("displayed notification rejected", status, err)
	}
}

func TestPromptNotificationFedCMSkipNeedsNoUnavailableReason(t *testing.T) {
	status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentSkipped})
	if err != nil || status.Outcome != onetap.PromptSkipped || status.Reason != "" {
		t.Fatal("FedCM skip depended on unavailable detailed notification", status, err)
	}
}

func TestPromptNotificationRejectsMissingForeignAndIncompatibleSignals(t *testing.T) {
	for _, notification := range []onetap.PromptNotification{
		{},
		{Mode: "unknown", Moment: onetap.PromptMomentSkipped},
		{Mode: onetap.PromptNotificationGIS, Moment: "unknown"},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentDismissed},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentSkipped},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentNotDisplayed},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentDisplayed, Reason: "credential_returned"},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentSkipped, Reason: "credential_returned"},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentDismissed, Reason: "user_cancel"},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentNotDisplayed, Reason: "tap_outside"},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentDismissed, Reason: " credential_returned"},
		{Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentDisplayed},
		{Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentNotDisplayed, Reason: "unknown_reason"},
		{Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentSkipped, Reason: "user_cancel"},
		{Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentSkipped, Reason: "auto_cancel"},
		{Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentDismissed, Reason: "success"},
		{Mode: onetap.PromptNotificationGIS, Moment: onetap.PromptMomentDismissed, Reason: strings.Repeat("credential-secret", 8192)},
	} {
		status, err := onetap.ClassifyPromptNotification(notification)
		var rejected *onetap.Error
		if !errors.As(err, &rejected) || rejected.Kind() != onetap.InvalidInput || status != (onetap.PromptStatus{}) || err.Error() != "onetap: invalid_input" {
			t.Fatal("invalid notification produced a status or exposed its input")
		}
	}
}

func TestPromptNotificationRedactsUnvalidatedBrowserInput(t *testing.T) {
	const secret = "browser-supplied-credential-must-not-leak"
	notification := onetap.PromptNotification{Mode: onetap.PromptNotificationMode(secret), Moment: onetap.PromptMoment(secret), Reason: secret}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, notification); strings.Contains(text, secret) || text != "onetap(redacted)" {
			t.Fatal("notification formatting exposed unvalidated input")
		}
	}
	if wire, err := json.Marshal(notification); err == nil || len(wire) != 0 {
		t.Fatal("unvalidated notification serialized")
	}
	if wire, err := notification.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("unvalidated notification serialized as text")
	}
}

func FuzzPromptNotification(f *testing.F) {
	f.Add("fedcm", "skipped", "")
	f.Add("gis", "dismissed", "credential_returned")
	f.Add("gis", "not_displayed", "unregistered_origin")
	f.Add("fedcm", "skipped", "user_cancel")
	f.Fuzz(func(t *testing.T, mode, moment, reason string) {
		status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{Mode: onetap.PromptNotificationMode(mode), Moment: onetap.PromptMoment(moment), Reason: reason})
		if err != nil {
			if status != (onetap.PromptStatus{}) || err.Error() != "onetap: invalid_input" {
				t.Fatal("rejected observation leaked input or produced a status")
			}
			return
		}
		switch status.Outcome {
		case onetap.PromptDisplayed, onetap.PromptUnavailable, onetap.PromptSkipped, onetap.PromptCredentialReturned, onetap.PromptCancelled, onetap.PromptRestarted:
		default:
			t.Fatal("notification produced a foreign outcome")
		}
		if status.Reason != reason || len(status.Reason) > 24 {
			t.Fatal("notification retained an unbounded or changed reason")
		}
	})
}
