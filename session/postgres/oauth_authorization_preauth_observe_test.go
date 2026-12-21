package postgres

import (
	"bytes"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func oauthIssuedObservationFixture(t *testing.T) (session.PreAuthTransaction, session.OAuthAuthorizationPreAuthScope, []any) {
	t.Helper()
	now := time.Date(2026, 12, 21, 12, 0, 0, 123456789, time.UTC)
	record, scope, _ := oauthAuthorizationConsumeFixture(t, now)
	spec, _ := record.OAuthAuthorizationBindings()
	payload, err := encodePreAuth(record)
	if err != nil {
		t.Fatal(err)
	}
	s := spec.Transaction
	return record, scope, []any{payload, s.Binding.IssuedAt.Format(storedTimeLayout), s.Binding.ExpiresAt.Format(storedTimeLayout), int64(s.Cookie.KeyVersion), bytes.Clone(s.Cookie.Sum[:]), strconv.FormatUint(s.Version, 10), "issued", strconv.FormatUint(s.Version, 10), now}
}

func TestObserveIssuedOAuthAuthorizationPreAuthPreservesOriginal(t *testing.T) {
	record, scope, values := oauthIssuedObservationFixture(t)
	spec, _ := record.OAuthAuthorizationBindings()
	rows := &accountSetTestRows{values: [][]any{values}}
	q := &accountSetTestQuery{rows: []*accountSetTestRows{rows}}
	got, err := ObserveIssuedOAuthAuthorizationPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, spec.Transaction.Binding.Intent.TenantID, spec.Transaction.Binding.ID, scope)
	if err != nil {
		t.Fatal("display-only original issued flow unavailable", err)
	}
	want, _ := record.OAuthAuthorizationBindings()
	bound, err := got.OAuthAuthorizationBindings()
	if err != nil || bound != want || !rows.closed || len(q.arguments) != 1 {
		t.Fatal("observation changed original scope, custody or timeline", err)
	}
}

func TestObserveIssuedOAuthAuthorizationPreAuthDeniesInactiveAndForeignState(t *testing.T) {
	record, scope, original := oauthIssuedObservationFixture(t)
	spec, _ := record.OAuthAuthorizationBindings()
	for name, change := range map[string]func([]any, *session.OAuthAuthorizationPreAuthScope){
		"reserved": func(v []any, _ *session.OAuthAuthorizationPreAuthScope) { v[6], v[7] = "reserved", "2" },
		"consumed": func(v []any, _ *session.OAuthAuthorizationPreAuthScope) { v[6], v[7] = "consumed", "3" },
		"expired":  func(v []any, _ *session.OAuthAuthorizationPreAuthScope) { v[8] = spec.Transaction.Binding.ExpiresAt },
		"not yet issued": func(v []any, _ *session.OAuthAuthorizationPreAuthScope) {
			v[8] = spec.Transaction.Binding.IssuedAt.Add(-time.Nanosecond)
		},
		"current version": func(v []any, _ *session.OAuthAuthorizationPreAuthScope) { v[7] = "2" },
		"request scope":   func(_ []any, s *session.OAuthAuthorizationPreAuthScope) { s.RequestDigest[0]++ },
		"client version":  func(_ []any, s *session.OAuthAuthorizationPreAuthScope) { s.ClientVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			values := append([]any(nil), original...)
			selected := scope
			change(values, &selected)
			rows := &accountSetTestRows{values: [][]any{values}}
			q := &accountSetTestQuery{rows: []*accountSetTestRows{rows}}
			got, err := ObserveIssuedOAuthAuthorizationPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, spec.Transaction.Binding.Intent.TenantID, spec.Transaction.Binding.ID, selected)
			var denied identity.ForbiddenError
			if !errors.As(err, &denied) || got != (session.PreAuthTransaction{}) || !rows.closed {
				t.Fatal("inactive or foreign flow became a current issued observation", err)
			}
		})
	}
}

func TestObserveIssuedOAuthAuthorizationPreAuthRejectsCorruptIndex(t *testing.T) {
	record, scope, original := oauthIssuedObservationFixture(t)
	spec, _ := record.OAuthAuthorizationBindings()
	for name, change := range map[string]func([]any){
		"canonical record": func(v []any) { v[0] = append(bytes.Clone(v[0].([]byte)), ' ') },
		"issued time":      func(v []any) { v[1] = spec.Transaction.Binding.IssuedAt.Add(time.Nanosecond).Format(storedTimeLayout) },
		"expiry":           func(v []any) { v[2] = spec.Transaction.Binding.ExpiresAt.Add(time.Nanosecond).Format(storedTimeLayout) },
		"digest version":   func(v []any) { v[3] = int64(1) },
		"digest":           func(v []any) { v[4] = make([]byte, 32) },
		"original version": func(v []any) { v[5] = "2" },
	} {
		t.Run(name, func(t *testing.T) {
			values := append([]any(nil), original...)
			change(values)
			rows := &accountSetTestRows{values: [][]any{values}}
			q := &accountSetTestQuery{rows: []*accountSetTestRows{rows}}
			got, err := ObserveIssuedOAuthAuthorizationPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, spec.Transaction.Binding.Intent.TenantID, spec.Transaction.Binding.ID, scope)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || got != (session.PreAuthTransaction{}) || !rows.closed {
				t.Fatal("corrupt physical index became an issued observation", err)
			}
		})
	}
}

func TestOAuthAuthorizationPreAuthObservationKeepsStructuralHistory(t *testing.T) {
	record, scope, values := oauthIssuedObservationFixture(t)
	spec, _ := record.OAuthAuthorizationBindings()
	rows := &accountSetTestRows{values: [][]any{values[:6]}}
	q := &accountSetTestQuery{rows: []*accountSetTestRows{rows}}
	got, err := ReadOAuthAuthorizationPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, spec.Transaction.Binding.Intent.TenantID, spec.Transaction.Binding.ID, scope)
	bound, bindErr := got.OAuthAuthorizationBindings()
	if err != nil || bindErr != nil || bound != spec || !rows.closed {
		t.Fatal("historical structural selected read changed", err, bindErr)
	}
	legacy := testPreAuth(t, spec.Transaction.Binding.IssuedAt)
	base, _ := legacy.Bindings()
	wire, _ := encodePreAuth(legacy)
	values[0] = wire
	rows = &accountSetTestRows{values: [][]any{values[:6]}}
	q = &accountSetTestQuery{rows: []*accountSetTestRows{rows}}
	loaded, err := ReadPreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, base.Binding.Intent.TenantID, base.Binding.ID)
	boundBase, bindErr := loaded.Bindings()
	if err != nil || bindErr != nil || boundBase != base || !rows.closed {
		t.Fatal("ordinary structural read changed", err, bindErr)
	}
}
