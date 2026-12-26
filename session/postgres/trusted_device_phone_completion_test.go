package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func trustedDevicePhoneCompletionFixture(t testing.TB) (Config, TrustedDevicePhonePasswordAdmissionConfig, *mfapg.TrustedDeviceCompletion, map[uint32]session.DigestKey) {
	t.Helper()
	key, _ := session.NewTrustedDeviceLookupKey(1, []byte("fixture-independent-device-digest-key"))
	cookie, _ := session.NewDigestKey(1, []byte("fixture-independent-cookie-digest-key"))
	policy, _ := mfa.NewTrustedDevicePolicy(30*24*time.Hour, 24*time.Hour)
	devices, err := mfapg.NewTrustedDeviceCompletion(mfapg.TrustedDeviceCompletionConfig{Deployment: "fixture", SessionSchema: "session_store", Policy: policy, LookupKeys: map[uint32]session.TrustedDeviceLookupKey{1: key}, CurrentKeyVersion: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	profile := TrustedDevicePhonePasswordAdmissionConfig{
		Profile:              IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"},
		NormalizationProfile: "identity.phone.e164-ascii-v1.metadata-v9.0.40", NormalizationVersion: 1,
	}
	return Config{Schema: "session_store", MaximumDuration: time.Second}, profile, devices, map[uint32]session.DigestKey{1: cookie}
}

func TestTrustedDevicePhoneCompletionRequiresExplicitPasswordAndNormalizationOwners(t *testing.T) {
	config, profile, devices, cookies := trustedDevicePhoneCompletionFixture(t)
	effect, err := NewTrustedDevicePhonePasswordCompletionEffect(config, profile, &devicePrimaryProbe{}, devices, cookies)
	if err != nil || effect == nil {
		t.Fatal("explicit native phone/password device profile unavailable", err)
	}
	for _, change := range []struct {
		name  string
		apply func(*TrustedDevicePhonePasswordAdmissionConfig)
	}{
		{"missing normalization", func(p *TrustedDevicePhonePasswordAdmissionConfig) { p.NormalizationProfile = "" }},
		{"missing version", func(p *TrustedDevicePhonePasswordAdmissionConfig) { p.NormalizationVersion = 0 }},
		{"invalid normalization", func(p *TrustedDevicePhonePasswordAdmissionConfig) { p.NormalizationProfile = "foreign profile" }},
		{"wrong primary method", func(p *TrustedDevicePhonePasswordAdmissionConfig) { p.Profile.AuthenticationMethod = "phone-otp" }},
		{"wrong credential owner", func(p *TrustedDevicePhonePasswordAdmissionConfig) { p.Profile.CredentialOwner = "identity/otp" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			foreign := profile
			change.apply(&foreign)
			if got, err := NewTrustedDevicePhonePasswordCompletionEffect(config, foreign, &devicePrimaryProbe{}, devices, cookies); err == nil || got != nil {
				t.Fatal("unselected phone/password authority accepted")
			}
		})
	}
	for _, primary := range []TrustedDevicePasswordPrimary{nil, (*devicePrimaryProbe)(nil)} {
		if got, err := NewTrustedDevicePhonePasswordCompletionEffect(config, profile, primary, devices, cookies); err == nil || got != nil {
			t.Fatal("phone completion omitted the native password owner")
		}
	}
	if _, _, err := effect.Apply(t.Context(), kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}, mfa.PartialAuthContinuation{}, mfapg.TrustedDeviceCompletionInput{}); err == nil {
		t.Fatal("phone profile replaced genuine native continuation custody")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := effect.Apply(ctx, kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}, mfa.PartialAuthContinuation{}, mfapg.TrustedDeviceCompletionInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("phone completion lost cancellation", err)
	}
	if _, err := json.Marshal(profile); err == nil {
		t.Fatal("phone admission configuration disclosed")
	}
}

func TestTrustedDevicePhoneCompletionAdmitsOnlyOriginalPhoneActionAndComparison(t *testing.T) {
	config, profile, devices, cookies := trustedDevicePhoneCompletionFixture(t)
	phone, err := NewTrustedDevicePhonePasswordCompletionEffect(config, profile, &devicePrimaryProbe{}, devices, cookies)
	if err != nil {
		t.Fatal(err)
	}
	email, err := NewTrustedDeviceCompletionEffect(config, profile.Profile, &devicePrimaryProbe{}, devices, cookies)
	if err != nil {
		t.Fatal(err)
	}
	intent := session.PreAuthIntent{Action: "identity.phone.password-signin", IdentifierBinding: [32]byte{1}}
	query := kernel.RecipientQuery{TenantID: "tenant", Kind: identity.IdentifierPhone, CanonicalValue: "+358401234567", Eligibility: kernel.RecipientVerified, NormalizationProfile: profile.NormalizationProfile, NormalizationVersion: profile.NormalizationVersion}
	if err := phone.requirePrimaryProfile(intent, query); err != nil {
		t.Fatal("exact phone/password comparison denied", err)
	}
	if err := email.requirePrimaryProfile(intent, query); err == nil {
		t.Fatal("ordinary email profile silently opted into phone admission")
	}
	for _, action := range []string{"identity.password.signin", "identity.username.signin", "identity.phone.otp-signin", "identity.password.signup", "identity.magic-link.consume"} {
		foreign := intent
		foreign.Action = action
		if phone.requirePrimaryProfile(foreign, query) == nil {
			t.Fatal("phone profile accepted another primary action", action)
		}
	}
	for _, change := range []struct {
		name  string
		apply func(*session.PreAuthIntent, *kernel.RecipientQuery)
	}{
		{"unbound original identifier", func(i *session.PreAuthIntent, _ *kernel.RecipientQuery) { i.IdentifierBinding = [32]byte{} }},
		{"email identifier", func(_ *session.PreAuthIntent, q *kernel.RecipientQuery) { q.Kind = identity.IdentifierEmail }},
		{"pending eligibility", func(_ *session.PreAuthIntent, q *kernel.RecipientQuery) {
			q.Eligibility = kernel.RecipientPendingOrVerified
		}},
		{"absent normalization", func(_ *session.PreAuthIntent, q *kernel.RecipientQuery) {
			q.NormalizationProfile, q.NormalizationVersion = "", 0
		}},
		{"foreign normalization", func(_ *session.PreAuthIntent, q *kernel.RecipientQuery) {
			q.NormalizationProfile = "other.phone.profile"
		}},
		{"foreign normalization version", func(_ *session.PreAuthIntent, q *kernel.RecipientQuery) { q.NormalizationVersion++ }},
	} {
		t.Run(change.name, func(t *testing.T) {
			i, q := intent, query
			change.apply(&i, &q)
			if phone.requirePrimaryProfile(i, q) == nil {
				t.Fatal("phone action/identifier comparison binding changed")
			}
		})
	}
	query.Kind, query.CanonicalValue = identity.IdentifierEmail, "person@example.test"
	query.NormalizationProfile, query.NormalizationVersion = "", 0
	for _, action := range []string{"identity.password.signin", "identity.username.signin"} {
		intent.Action, intent.IdentifierBinding = action, [32]byte{}
		if email.requirePrimaryProfile(intent, query) != nil {
			t.Fatal("ordinary email/username compatibility changed")
		}
	}
}

func TestTrustedDevicePhoneCompletionPreservesConsumedOriginalBrowserRecord(t *testing.T) {
	now := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	spec, _ := testPreAuth(t, now).Bindings()
	spec.Binding.Intent.Action = "identity.phone.password-signin"
	spec.Binding.Intent.IdentifierBinding = [32]byte{51}
	original, err := session.NewPreAuthTransaction(spec)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := encodePreAuth(original)
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: spec.Binding.Intent.TenantID, AnonymousFlowID: string(spec.Binding.ID)}
	check := func(flow session.PreAuthTransaction, at time.Time, purpose string) error {
		query := &consumedMFAFlowQuery{rows: &consumedMFAFlowRows{record: stored}, purpose: purpose}
		return requireMFAConsumedPreAuth(t.Context(), query, func(context.Context) (time.Time, error) { return at, nil }, binding, Config{Schema: "session_store", MaximumDuration: time.Second}, flow, "AwMDAwMDAwMDAwMDAwMDAw")
	}
	if err := check(original, now, spec.Binding.Intent.Action); err != nil {
		t.Fatal("original consumed phone browser record denied", err)
	}
	for _, change := range []struct {
		name  string
		apply func(*session.PreAuthTransactionSpec)
	}{
		{"identifier commitment", func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.IdentifierBinding[0]++ }},
		{"missing identifier commitment", func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.IdentifierBinding = [32]byte{} }},
		{"origin", func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.Origin = "https://other.test" }},
		{"callback", func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.CallbackURL = "https://other.test/return" }},
		{"nonce", func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.Nonce[0]++ }},
		{"policy", func(s *session.PreAuthTransactionSpec) { s.Binding.Intent.PolicyVersion-- }},
		{"cookie", func(s *session.PreAuthTransactionSpec) { s.Cookie.Sum[0]++ }},
		{"version", func(s *session.PreAuthTransactionSpec) { s.Version++ }},
		{"expiry", func(s *session.PreAuthTransactionSpec) { s.Binding.ExpiresAt = s.Binding.ExpiresAt.Add(time.Second) }},
		{"remember", func(s *session.PreAuthTransactionSpec) {
			remember, err := session.ResolveRememberPolicy(session.PersistentSession, session.LifetimeConfig{Default: session.PersistentSession, AbsoluteTTL: 2 * time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			s.Binding.Intent.Remember = remember
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			changed := spec
			change.apply(&changed)
			flow, err := session.NewPreAuthTransaction(changed)
			if err != nil {
				t.Fatal(err)
			}
			if check(flow, now, spec.Binding.Intent.Action) == nil {
				t.Fatal("completion accepted a rewritten original phone browser")
			}
		})
	}
	if check(original, spec.Binding.ExpiresAt, spec.Binding.Intent.Action) == nil {
		t.Fatal("completion renewed the original browser expiry")
	}
	if check(original, now, "identity.password.signin") == nil {
		t.Fatal("phone browser borrowed an email primary's committed purpose")
	}
}

// A remembered-device sign-in records its primary method, never a factor, and
// each last-login constructor needs a policy allowing its primaries.
func TestTrustedDeviceCompletionLastLoginMethodSelection(t *testing.T) {
	for action, want := range map[string]session.LoginMethodID{
		"identity.password.signin": "password", "identity.username.signin": "username", "identity.phone.password-signin": "phone-password",
	} {
		if got, ok := trustedDeviceLoginMethod(action); !ok || got != want {
			t.Fatal("remembered-device primary method", action, got)
		}
	}
	for _, action := range []string{"", "identity.mfa.totp-verify", "identity.otp.signin", "identity.passkey.signin-verify"} {
		if _, ok := trustedDeviceLoginMethod(action); ok {
			t.Fatal("a non-password intent named a remembered-device method", action)
		}
	}
	policy := func(methods ...session.LoginMethodID) session.LastLoginMethodPolicy {
		t.Helper()
		p, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: methods})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	config, profile, devices, cookies := trustedDevicePhoneCompletionFixture(t)
	for _, refused := range []session.LastLoginMethodPolicy{{}, policy("totp"), policy("phone-password")} {
		if e, err := NewTrustedDeviceCompletionEffectWithLastLoginMethod(config, profile.Profile, &devicePrimaryProbe{}, devices, cookies, refused); err == nil || e != nil {
			t.Fatal("email/username device recorder accepted a policy without its primaries")
		}
	}
	for _, refused := range []session.LastLoginMethodPolicy{{}, policy("password")} {
		if e, err := NewTrustedDevicePhonePasswordCompletionEffectWithLastLoginMethod(config, profile, &devicePrimaryProbe{}, devices, cookies, refused); err == nil || e != nil {
			t.Fatal("phone device recorder accepted a policy without phone-password")
		}
	}
	if e, err := NewTrustedDeviceCompletionEffectWithLastLoginMethod(config, profile.Profile, &devicePrimaryProbe{}, devices, cookies, policy("username")); err != nil || e == nil || e.lastLogin == nil {
		t.Fatal("username-only device recorder refused", err)
	}
	if e, err := NewTrustedDevicePhonePasswordCompletionEffectWithLastLoginMethod(config, profile, &devicePrimaryProbe{}, devices, cookies, policy("phone-password")); err != nil || e == nil || e.lastLogin == nil || e.phoneNormalizationProfile == "" {
		t.Fatal("phone device recorder refused", err)
	}
}
