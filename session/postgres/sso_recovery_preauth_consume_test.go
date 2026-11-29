package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func ssoRecoveryConsumeFixture(t testing.TB, at time.Time) (session.PreAuthTransaction, PreAuthUse, session.Token, session.DigestKey) {
	t.Helper()
	b, err := testSSORecoveryPreAuth(t).SSORecoveryBindings()
	if err != nil {
		t.Fatal(err)
	}
	b.Transaction.Binding.IssuedAt, b.Transaction.Binding.ExpiresAt = at, at.Add(5*time.Minute)
	cookie, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(7, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b.Transaction.Cookie, err = cookie.SSORecoveryPreAuthDigest(key, b.Transaction.Binding, b.Scope)
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSSORecoveryPreAuthTransaction(b)
	if err != nil {
		t.Fatal(err)
	}
	id := identity.CommandID("AgICAgICAgICAgICAgICAg")
	use := PreAuthUse{Command: identity.CommandBinding{CommandID: id, TenantID: b.Transaction.Binding.Intent.TenantID,
		UserID: b.Scope.RecipientID, ActorID: "recovery-service", ActorKind: authorization.SubjectServiceAccount,
		RecordID: b.Scope.OrganizationID, OperationID: "identity.sso.break-glass.consume", SchemaID: "identity.sso.break-glass.consume.native-v1", SchemaVersion: 1,
		PolicyID: b.Transaction.Binding.Intent.PolicyID, PolicyVersion: b.Transaction.Binding.Intent.PolicyVersion, CorrelationID: string(id)}, Fingerprint: [32]byte{19}, Generation: 1}
	return original, use, cookie, key
}

type ssoRecoveryConsumeQuery struct {
	payload       []byte
	now           time.Time
	reads, writes int
	rows          []*consumedMFAFlowRows
	failWrite     int
}

func (q *ssoRecoveryConsumeQuery) Query(_ context.Context, _ string, args ...any) (*consumedMFAFlowRows, error) {
	q.reads++
	r := &consumedMFAFlowRows{record: q.payload}
	if len(args) == 0 {
		r.clock = &q.now
	}
	q.rows = append(q.rows, r)
	return r, nil
}

func (q *ssoRecoveryConsumeQuery) Exec(_ context.Context, _ string, args ...any) (int64, error) {
	q.writes++
	if q.writes == q.failWrite {
		return 0, errors.New("fixture write failure")
	}
	if len(args) != 7 || q.writes == 1 && (args[2] != "reserved" || args[3] != "2") || q.writes == 2 && (args[2] != "consumed" || args[3] != "3") {
		return 0, errors.New("unexpected existing pre-auth transition")
	}
	return 1, nil
}

func TestConsumeSSORecoveryPreAuthOriginalBrowserAndNativeUse(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 123456789, time.UTC)
	original, use, cookie, key := ssoRecoveryConsumeFixture(t, now)
	b, _ := original.SSORecoveryBindings()
	payload, err := encodePreAuth(original)
	if err != nil {
		t.Fatal(err)
	}
	q := &ssoRecoveryConsumeQuery{payload: payload, now: now.Add(time.Minute)}
	if err := ConsumeSSORecoveryPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, original, use, b.Scope, b.Transaction.Binding.Intent.Origin, cookie, key); err != nil {
		t.Fatal("exact original browser could not enter the two existing native transitions", err)
	}
	if q.reads != 4 || q.writes != 2 {
		t.Fatal("recovery did not use the original lock/clock and reserve/finalize path")
	}
	for _, rows := range q.rows {
		if !rows.closed {
			t.Fatal("recovery browser consumption leaked a borrowed cursor")
		}
	}
	for _, fail := range []int{1, 2} {
		q := &ssoRecoveryConsumeQuery{payload: payload, now: now, failWrite: fail}
		if err := ConsumeSSORecoveryPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, original, use, b.Scope, b.Transaction.Binding.Intent.Origin, cookie, key); err == nil || q.writes != fail {
			t.Fatal("native transition failure became successful recovery consumption")
		}
	}
}

func TestConsumeSSORecoveryPreAuthRejectsForeignCustodyBeforeWrites(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	original, use, cookie, key := ssoRecoveryConsumeFixture(t, now)
	b, _ := original.SSORecoveryBindings()
	payload, err := encodePreAuth(original)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*PreAuthUse){
		"wrong operation":                  func(u *PreAuthUse) { u.Command.OperationID = "identity.sso.break-glass.issue" },
		"wrong schema":                     func(u *PreAuthUse) { u.Command.SchemaID = "identity.sso.break-glass.consume.alias" },
		"wrong schema version":             func(u *PreAuthUse) { u.Command.SchemaVersion++ },
		"wrong tenant":                     func(u *PreAuthUse) { u.Command.TenantID = "foreign" },
		"wrong recipient":                  func(u *PreAuthUse) { u.Command.UserID = "foreign" },
		"wrong organization":               func(u *PreAuthUse) { u.Command.RecordID = "foreign" },
		"wrong auth policy":                func(u *PreAuthUse) { u.Command.PolicyID = "foreign" },
		"enforcement is not auth revision": func(u *PreAuthUse) { u.Command.PolicyVersion = b.Scope.PolicyVersion },
		"wrong actor kind":                 func(u *PreAuthUse) { u.Command.ActorKind = authorization.SubjectUser },
		"recipient is not service":         func(u *PreAuthUse) { u.Command.ActorID = identity.ActorID(u.Command.UserID) },
		"wrong correlation":                func(u *PreAuthUse) { u.Command.CorrelationID = "foreign" },
		"anonymous subject":                func(u *PreAuthUse) { u.Command.AnonymousFlowID = string(b.Transaction.Binding.ID) },
		"command is browser": func(u *PreAuthUse) {
			u.Command.CommandID = identity.CommandID(b.Transaction.Binding.ID)
			u.Command.CorrelationID = string(u.Command.CommandID)
		},
		"command is capability": func(u *PreAuthUse) {
			u.Command.CommandID = identity.CommandID(b.Scope.CapabilityID)
			u.Command.CorrelationID = string(u.Command.CommandID)
		},
		"missing fingerprint": func(u *PreAuthUse) { u.Fingerprint = [32]byte{} },
		"missing generation":  func(u *PreAuthUse) { u.Generation = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := use
			change(&bad)
			q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
			if err := ConsumeSSORecoveryPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, original, bad, b.Scope, b.Transaction.Binding.Intent.Origin, cookie, key); err == nil || q.writes != 0 {
				t.Fatal("foreign command custody wrote the original browser")
			}
		})
	}
	for name, change := range map[string]func(*session.SSORecoveryPreAuthScope){
		"organization": func(s *session.SSORecoveryPreAuthScope) { s.OrganizationID = "foreign" },
		"recipient":    func(s *session.SSORecoveryPreAuthScope) { s.RecipientID = "foreign" },
		"policy":       func(s *session.SSORecoveryPreAuthScope) { s.PolicyVersion-- },
		"capability":   func(s *session.SSORecoveryPreAuthScope) { s.CapabilityID = "foreign" },
	} {
		t.Run("scope "+name, func(t *testing.T) {
			expected := b.Scope
			change(&expected)
			q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
			if err := ConsumeSSORecoveryPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, original, use, expected, b.Transaction.Binding.Intent.Origin, cookie, key); err == nil || q.writes != 0 {
				t.Fatal("substituted recovery scope wrote the original browser")
			}
		})
	}
	wrongCookie, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := session.NewDigestKey(7, bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	wrongVersion, err := session.NewDigestKey(8, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		origin string
		cookie session.Token
		key    session.DigestKey
	}{
		{"https://foreign.test", cookie, key}, {b.Transaction.Binding.Intent.Origin, wrongCookie, key},
		{b.Transaction.Binding.Intent.Origin, cookie, wrongKey}, {b.Transaction.Binding.Intent.Origin, cookie, wrongVersion},
		{b.Transaction.Binding.Intent.Origin, session.Token{}, key}, {b.Transaction.Binding.Intent.Origin, cookie, session.DigestKey{}},
	} {
		q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
		if err := ConsumeSSORecoveryPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, original, use, b.Scope, test.origin, test.cookie, test.key); err == nil || q.writes != 0 {
			t.Fatal("foreign browser possession wrote the original recovery flow")
		}
	}
	legacy := testPreAuth(t, now)
	q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
	if err := ConsumeSSORecoveryPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, legacy, use, b.Scope, b.Transaction.Binding.Intent.Origin, cookie, key); err == nil || q.writes != 0 {
		t.Fatal("ordinary preauthentication entered recovery consumption")
	}
}
