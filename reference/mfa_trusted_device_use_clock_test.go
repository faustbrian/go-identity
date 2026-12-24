package reference

import (
	"bytes"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// The trusted-device step judges its password-primary continuation and
// pre-auth flow, both stamped on the application clock, on database time.
// With the database trailing within identity.MaximumStampLead the browser
// check admits; beyond it, or past either deadline, it refuses.
func TestTrustedDeviceUseBrowserAcrossClocks(t *testing.T) {
	token, err := session.ParseToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB")
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(7, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 10 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	stamped := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	binding := session.PreAuthBinding{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Intent: session.PreAuthIntent{TenantID: "tenant", Action: "identity.password.signin", Origin: "https://identity.test", Nonce: [32]byte{1}, Remember: remember, PolicyID: "login-policy", PolicyVersion: 3}, IssuedAt: stamped, ExpiresAt: stamped.Add(5 * time.Minute)}
	cookie, err := token.PreAuthDigest(key, binding)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: cookie, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	phase := &trustedDeviceUsePhase{
		state:   &passwordTrustedDeviceUseState{base: &magicLinkTOTPState{config: MagicLinkTOTPCompletionConfig{CookieKeys: map[uint32]session.DigestKey{7: key}}}},
		request: MFATrustedDeviceUseRequest{Cookie: auth.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB")},
		input:   &magicTOTPInput{flow: flow, scope: mfa.ContinuationSpec{IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute), PrimaryProofExpiresAt: stamped.Add(2 * time.Minute)}},
	}
	for _, tc := range []struct {
		name     string
		database time.Time
		admitted bool
	}{
		{"database trails by 2s", stamped.Add(-2 * time.Second), true},
		{"database leads by 100ms", stamped.Add(100 * time.Millisecond), true},
		{"database trails beyond the maximum lead", stamped.Add(-identity.MaximumStampLead - time.Second), false},
		{"continuation expired on database time", stamped.Add(time.Minute), false},
	} {
		err := phase.browser(t.Context(), tc.database)
		if tc.admitted && err != nil || !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(tc.name, err)
		}
	}
}
