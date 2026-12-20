//go:build integration

package reference_test

import "testing"

// Reuses real registration, original browser, delivery, supersession, consuming
// session and replay. Only a native denial classification assertion is added.
func TestReferencePostgresMagicLinkNativeDenialHTTPS(t *testing.T) {
	denial := &referenceMagicLinkErrorLocaleFixture{requireNativeDenial: true}
	delivery := &referenceMagicLinkLocaleJourney{requested: "en", subject: "Sign-in link", bodyPrefix: "Sign in: ", messages: make(chan referenceSignupDeliveryMessage, 4)}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkLocale: delivery, magicLinkErrorLocale: denial}, false, true)
	if denial.nativeDenials != 1 || !denial.freshConsume || !denial.consumeReplay {
		t.Fatal("selected callback profile did not prove native denial, fresh authentication and replay")
	}
}
