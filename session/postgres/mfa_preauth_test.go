package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type consumedMFAFlowRows struct {
	record       []byte
	clock        *time.Time
	read, closed bool
}

func (r *consumedMFAFlowRows) Next() bool {
	if r.read {
		return false
	}
	r.read = true
	return true
}
func (r *consumedMFAFlowRows) Scan(dest ...any) error {
	if r.clock != nil {
		*dest[0].(*time.Time) = *r.clock
		return nil
	}
	*dest[0].(*[]byte) = bytes.Clone(r.record)
	return nil
}
func (*consumedMFAFlowRows) Err() error { return nil }
func (r *consumedMFAFlowRows) Close()   { r.closed = true }

type consumedMFAFlowQuery struct {
	rows    *consumedMFAFlowRows
	purpose string
	clock   *consumedMFAFlowRows
}

func TestMFAPasskeyConsumedBrowserCannotEnterAnotherPrimaryProfile(t *testing.T) {
	now := time.Now().UTC()
	s, _ := testPreAuth(t, now).Bindings()
	b := identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: s.Binding.Intent.TenantID, AnonymousFlowID: string(s.Binding.ID)}
	for _, purpose := range []string{"identity.passkey.signin-verify", "identity.password.signin", "identity.magic-link.consume", "identity.password.signup", "identity.oauth.callback"} {
		for _, origin := range []consumedPreAuthOrigin{consumedPreAuthPrimary, consumedPreAuthPasskey, consumedPreAuthOAuth} {
			s.Binding.Intent.Action = purpose
			flow, err := session.NewPreAuthTransaction(s)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := encodePreAuth(flow)
			if err != nil {
				t.Fatal(err)
			}
			// The OAuth challenge, not the start, consumed its browser.
			consumer := purpose
			if origin == consumedPreAuthOAuth {
				consumer = "identity.oauth.mfa-challenge"
			}
			q := &consumedMFAFlowQuery{rows: &consumedMFAFlowRows{record: wire}, purpose: consumer}
			err = requireMFAConsumedPreAuthOrigin(t.Context(), q, func(context.Context) (time.Time, error) { return now, nil }, b, Config{Schema: "session_store", MaximumDuration: time.Second}, flow, "AwMDAwMDAwMDAwMDAwMDAw", origin)
			want := origin == consumedPreAuthPasskey && purpose == "identity.passkey.signin-verify" || origin == consumedPreAuthOAuth && purpose == "identity.oauth.callback" || origin == consumedPreAuthPrimary && (purpose == "identity.password.signin" || purpose == "identity.magic-link.consume")
			if want != (err == nil) || want != q.rows.closed {
				t.Fatal("consumed browser crossed original primary profile", purpose, origin, err)
			}
		}
	}
	if err := RequireMFAOAuthConsumedPreAuth(t.Context(), kernel.Work{}, nil, identity.Command{}, Config{}, session.PreAuthTransaction{}, ""); err == nil {
		t.Fatal("unowned Work admitted a consumed OAuth browser")
	}
	if err := RequireMFAOAuthConsumedPreAuthAttempt(t.Context(), kernel.MFATOTPAttemptWork{}, nil, Config{}, session.PreAuthTransaction{}, ""); err == nil {
		t.Fatal("unowned attempt admitted a consumed OAuth browser")
	}
	if err := RequireMFAOAuthConsumedPreAuthRecoveryAttempt(t.Context(), kernel.MFARecoveryAttemptWork{}, nil, Config{}, session.PreAuthTransaction{}, ""); err == nil {
		t.Fatal("unowned recovery attempt admitted a consumed OAuth browser")
	}
	if err := RequireMFAPasskeyConsumedPreAuth(t.Context(), kernel.Work{}, nil, identity.Command{}, Config{}, session.PreAuthTransaction{}, ""); err == nil {
		t.Fatal("unowned Work admitted consumed passkey browser")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireMFAPasskeyConsumedPreAuth(ctx, kernel.Work{}, nil, identity.Command{}, Config{}, session.PreAuthTransaction{}, ""); err == nil {
		t.Fatal("canceled unowned Work admitted consumed passkey browser")
	}
}

func (q *consumedMFAFlowQuery) Query(_ context.Context, _ string, args ...any) (*consumedMFAFlowRows, error) {
	if len(args) == 0 && q.clock != nil {
		return q.clock, nil
	}
	if len(args) != 10 || args[9] != q.purpose {
		return nil, identity.ForbiddenError{}
	}
	return q.rows, nil
}

func TestMFAOTPConsumedPrimaryUsesOriginalExpiryAndClosesRows(t *testing.T) {
	now := time.Now().UTC()
	s, _ := testPreAuth(t, now).Bindings()
	s.Binding.Intent.Action = "identity.password.signin"
	original, err := session.NewPreAuthTransaction(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := encodePreAuth(original)
	b := identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: s.Binding.Intent.TenantID, AnonymousFlowID: string(s.Binding.ID), ActorID: "actor", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.otp-verify", SchemaID: "mfa-otp-verify", SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "correlation"}
	for _, expired := range []bool{false, true} {
		at := now
		if expired {
			at = s.Binding.ExpiresAt
		}
		rows := &consumedMFAFlowRows{record: wire}
		clock := &consumedMFAFlowRows{clock: &at}
		q := &consumedMFAFlowQuery{rows: rows, purpose: s.Binding.Intent.Action, clock: clock}
		err := RequireMFAOTPConsumedPreAuth(t.Context(), q, b, Config{Schema: "session_store", MaximumDuration: time.Second}, original, "AwMDAwMDAwMDAwMDAwMDAw")
		if expired != (err != nil) || !rows.closed || !clock.closed {
			t.Fatal("OTP primary read changed expiry or leaked cursors", err)
		}
	}
	q := &consumedMFAFlowQuery{rows: &consumedMFAFlowRows{record: wire}, purpose: s.Binding.Intent.Action}
	bad := b
	bad.OperationID = "identity.otp.consume"
	if RequireMFAOTPConsumedPreAuth(t.Context(), q, bad, Config{Schema: "session_store", MaximumDuration: time.Second}, original, "AwMDAwMDAwMDAwMDAwMDAw") == nil || q.rows.read {
		t.Fatal("unrelated operation reached consumed MFA primary")
	}
}

func TestMFASecurityKeyConsumedPrimaryUsesOriginalExpiryAndClosesRows(t *testing.T) {
	now := time.Now().UTC()
	s, _ := testPreAuth(t, now).Bindings()
	s.Binding.Intent.Action = "identity.password.signin"
	original, err := session.NewPreAuthTransaction(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := encodePreAuth(original)
	for _, op := range [][2]string{{"identity.mfa.security-key-assert-options", "mfa-security-key-assert-options"}, {"identity.mfa.security-key-assert-verify", "mfa-security-key-assert-verify"}} {
		b := identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: s.Binding.Intent.TenantID, AnonymousFlowID: string(s.Binding.ID), ActorID: "actor", ActorKind: authorization.SubjectServiceAccount, OperationID: op[0], SchemaID: op[1], SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "correlation"}
		for _, expired := range []bool{false, true} {
			at := now
			if expired {
				at = s.Binding.ExpiresAt
			}
			rows := &consumedMFAFlowRows{record: wire}
			clock := &consumedMFAFlowRows{clock: &at}
			q := &consumedMFAFlowQuery{rows: rows, purpose: s.Binding.Intent.Action, clock: clock}
			err := RequireMFASecurityKeyConsumedPreAuth(t.Context(), q, b, Config{Schema: "session_store", MaximumDuration: time.Second}, original, "AwMDAwMDAwMDAwMDAwMDAw")
			if expired != (err != nil) || !rows.closed || !clock.closed {
				t.Fatal("security-key primary read changed expiry or leaked cursors", op[0], err)
			}
		}
		for name, change := range map[string]func(*identity.CommandBinding){
			"otp operation": func(b *identity.CommandBinding) {
				b.OperationID, b.SchemaID = "identity.mfa.otp-verify", "mfa-otp-verify"
			},
			"user subject": func(b *identity.CommandBinding) { b.UserID = "user-a" },
			"no flow":      func(b *identity.CommandBinding) { b.AnonymousFlowID = "" },
		} {
			bad := b
			change(&bad)
			q := &consumedMFAFlowQuery{rows: &consumedMFAFlowRows{record: wire}, purpose: s.Binding.Intent.Action}
			if RequireMFASecurityKeyConsumedPreAuth(t.Context(), q, bad, Config{Schema: "session_store", MaximumDuration: time.Second}, original, "AwMDAwMDAwMDAwMDAwMDAw") == nil || q.rows.read {
				t.Fatal("foreign binding reached the consumed MFA primary", name)
			}
		}
	}
}

func TestMFAConsumedPreAuthPasswordAndMagicLinkOrigins(t *testing.T) {
	now := time.Now().UTC()
	original := testPreAuth(t, now)
	spec, _ := original.Bindings()
	for _, action := range []string{"identity.password.signin", "identity.username.signin", "identity.phone.password-signin", "identity.magic-link.consume", "identity.password.reset.complete"} {
		t.Run(action, func(t *testing.T) {
			spec.Binding.Intent.Action = action
			flow, err := session.NewPreAuthTransaction(spec)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := encodePreAuth(flow)
			if err != nil {
				t.Fatal(err)
			}
			rows := &consumedMFAFlowRows{record: wire}
			query := &consumedMFAFlowQuery{rows: rows, purpose: action}
			binding := identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: spec.Binding.Intent.TenantID, AnonymousFlowID: string(spec.Binding.ID)}
			err = requireMFAConsumedPreAuth(context.Background(), query, func(context.Context) (time.Time, error) { return now, nil }, binding, Config{Schema: "session_store", MaximumDuration: time.Second}, flow, "AwMDAwMDAwMDAwMDAwMDAw")
			if action == "identity.password.reset.complete" {
				if err == nil || rows.read {
					t.Fatal("non-signin primary admitted")
				}
				return
			}
			if err != nil {
				t.Fatal("committed signin primary denied", err)
			}
			if !rows.closed {
				t.Fatal("cursor leaked")
			}
		})
	}
}

func TestMFAConsumedPreAuthRequiresOriginalNativeCustody(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if err := RequireMFAConsumedPreAuth(ctx, kernel.Work{}, nil, identity.Command{}, Config{Schema: "session_store", MaximumDuration: time.Second}, session.PreAuthTransaction{}, "AQEBAQEBAQEBAQEBAQEBAQ"); err == nil {
			t.Fatal("unowned browser metadata admitted MFA")
		}
		if err := RequireMFAConsumedPreAuthAttempt(ctx, kernel.MFATOTPAttemptWork{}, nil, Config{Schema: "session_store", MaximumDuration: time.Second}, session.PreAuthTransaction{}, "AQEBAQEBAQEBAQEBAQEBAQ"); err == nil {
			t.Fatal("unowned counted attempt admitted browser metadata")
		}
		if err := RequireMFAConsumedPreAuthRecoveryAttempt(ctx, kernel.MFARecoveryAttemptWork{}, nil, Config{Schema: "session_store", MaximumDuration: time.Second}, session.PreAuthTransaction{}, "AQEBAQEBAQEBAQEBAQEBAQ"); err == nil {
			t.Fatal("unowned recovery attempt admitted browser metadata")
		}
	}
}

// A consumed browser enters only the completion profiles its origin admits:
// OAuth gains the recovery-code profile beside TOTP, passkey stays TOTP-only,
// and neither enters the remembered-device profile.
func TestConsumedPreAuthOperationAdmittedByOrigin(t *testing.T) {
	totp, recovery, device := mfaTOTPCompletionSessionOperation(), mfaRecoveryCompletionSessionOperation(), trustedDeviceCompletionSessionOperation()
	for _, row := range []struct {
		origin consumedPreAuthOrigin
		op     identity.FeatureOperation
		want   bool
	}{
		{consumedPreAuthOAuth, totp, true}, {consumedPreAuthOAuth, recovery, true}, {consumedPreAuthOAuth, device, false},
		{consumedPreAuthPasskey, totp, true}, {consumedPreAuthPasskey, recovery, false}, {consumedPreAuthPasskey, device, false},
		{consumedPreAuthPrimary, recovery, true}, {consumedPreAuthPrimary, device, true}, {consumedPreAuthVerification, totp, true},
		{consumedPreAuthOrigin(99), totp, false},
	} {
		if got := consumedPreAuthOperationAdmitted(row.origin, row.op); got != row.want {
			t.Fatal("consumed browser profile admission", row.origin, row.op.OperationID, got)
		}
	}
}
