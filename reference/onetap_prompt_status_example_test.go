package reference_test

import (
	"errors"
	"fmt"

	"github.com/faustbrian/go-identity/oauth/onetap"
)

func Example_oneTapPromptStatus() {
	prompt, err := onetap.NewOneTapPromptOptions(onetap.OneTapPromptConfig{
		Context: onetap.PromptSignIn, CancelOnTapOutside: true,
	})
	if err != nil {
		return
	}
	options, err := onetap.NewBrowserStartOptions(prompt, onetap.OneTapButtonOptions{})
	if err != nil {
		return
	}
	projection, err := options.Projection()
	if err != nil {
		return
	}
	// These presentation options accompany the native Start request. They do
	// not supply its client, nonce, flow cookie or account authority.
	fmt.Println(projection.Experience, projection.Prompt.Context)

	// The consumer's GIS moment listener forwards only its typed UI observation.
	// FedCM does not require a detailed skipped reason or display notification.
	skipped, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{
		Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentSkipped,
	})
	if err != nil {
		return
	}
	fmt.Println(skipped.Outcome)

	cancelled, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{
		Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentDismissed, Reason: "cancel_called",
	})
	if err != nil {
		return
	}
	fmt.Println(cancelled.Outcome)

	restarted, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{
		Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentDismissed, Reason: "flow_restarted",
	})
	if err != nil {
		return
	}
	fmt.Println(restarted.Outcome)

	delivered, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{
		Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentDismissed, Reason: "credential_returned",
	})
	if err != nil {
		return
	}
	// This UI outcome is not authentication. Submit the separate credential to
	// the opt-in /v1/oauth/onetap-callback with its original flow and CSRF proof.
	fmt.Println(delivered.Outcome, "still requires native callback verification")
	// Output:
	// prompt signin
	// skipped
	// cancelled
	// restarted
	// credential_returned still requires native callback verification
}

func Example_oneTapPromptStatus_invalidFedCMObservation() {
	// Do not pass a legacy display observation or invent its missing reason.
	status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{
		Mode: onetap.PromptNotificationFedCM, Moment: onetap.PromptMomentNotDisplayed, Reason: "unknown_reason",
	})
	rejected, ok := errors.AsType[*onetap.Error](err)
	if !ok {
		return
	}
	fmt.Println(rejected.Kind(), status == (onetap.PromptStatus{}))
	// Output:
	// invalid_input true
}
