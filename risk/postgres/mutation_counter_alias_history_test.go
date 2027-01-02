package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

// The original counter key readers refuse each invalid argument alone as an
// invalid counter command before any read, and a complete request reaches
// the database, which the unreachable lazy pool reports as unavailable.
func TestOriginalCounterKeysRefuseEachInvalidArgument(t *testing.T) {
	config := protectedConfig(t)
	config.RetainCounterKeyVersions = true
	repository, err := NewRepository(config)
	if err != nil {
		t.Fatal(err)
	}
	pool := lazyPool(t)
	at := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	unlink := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "subject", ActorID: "subject", ActorKind: authorization.SubjectUser, OperationID: "identity.account.unlink", SchemaID: "identity-account", SchemaVersion: 1, RecordID: "link", PolicyVersion: repository.policy}
	link := unlink
	link.OperationID = "identity.account.link-start"
	token := unlink
	token.OperationID = "identity.account.link-token"
	var unavailable identity.UnavailableError
	type reader func(context.Context, *Repository, identity.CommandBinding, time.Time, time.Duration) error
	unlinkRead := func(ctx context.Context, r *Repository, b identity.CommandBinding, at time.Time, d time.Duration) error {
		_, _, err := r.OriginalAccountUnlinkCounterKeys(ctx, pool, b, at, d)
		return err
	}
	linkRead := func(ctx context.Context, r *Repository, b identity.CommandBinding, at time.Time, d time.Duration) error {
		_, _, err := r.OriginalOAuthLinkCounterKeys(ctx, pool, b, at, d)
		return err
	}
	for name, tc := range map[string]struct {
		read reader
		b    identity.CommandBinding
	}{"unlink": {unlinkRead, unlink}, "link start": {linkRead, link}, "link token": {linkRead, token}} {
		if err := tc.read(context.Background(), repository, tc.b, at, time.Second); !errors.As(err, &unavailable) {
			t.Fatal("a complete", name, "request did not reach the database", err)
		}
		if err := tc.read(context.Background(), repository, tc.b, at, 30*time.Second); !errors.As(err, &unavailable) {
			t.Fatal("a 30s", name, "request did not reach the database", err)
		}
		if err := tc.read(context.Background(), repository, tc.b, at, time.Millisecond); !errors.As(err, &unavailable) && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("a 1ms", name, "request did not reach the database", err)
		}
	}
	var missing context.Context
	plain, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	noCounters := *repository
	noCounters.counters = nil
	binding := func(change func(*identity.CommandBinding)) identity.CommandBinding {
		b := unlink
		change(&b)
		return b
	}
	refusals := map[string]func() error{
		"a missing context":        func() error { return unlinkRead(missing, repository, unlink, at, time.Second) },
		"a missing repository":     func() error { return unlinkRead(context.Background(), nil, unlink, at, time.Second) },
		"no retained key versions": func() error { return unlinkRead(context.Background(), plain, unlink, at, time.Second) },
		"no counters":              func() error { return unlinkRead(context.Background(), &noCounters, unlink, at, time.Second) },
		"a pool without a database": func() error {
			_, _, err := repository.OriginalAccountUnlinkCounterKeys(context.Background(), &database.Pool{}, unlink, at, time.Second)
			return err
		},
		"a missing pool": func() error {
			_, _, err := repository.OriginalAccountUnlinkCounterKeys(context.Background(), nil, unlink, at, time.Second)
			return err
		},
		"a sub-millisecond duration": func() error {
			return unlinkRead(context.Background(), repository, unlink, at, time.Millisecond-time.Nanosecond)
		},
		"a duration over 30s": func() error {
			return unlinkRead(context.Background(), repository, unlink, at, 30*time.Second+time.Nanosecond)
		},
		"a zero time": func() error { return unlinkRead(context.Background(), repository, unlink, time.Time{}, time.Second) },
		"a non-UTC time": func() error {
			return unlinkRead(context.Background(), repository, unlink, at.In(time.FixedZone("x", 0)), time.Second)
		},
		"a sub-microsecond time": func() error {
			return unlinkRead(context.Background(), repository, unlink, at.Add(time.Nanosecond), time.Second)
		},
		"another policy version": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.PolicyVersion++ }), at, time.Second)
		},
		"a service actor": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount }), at, time.Second)
		},
		"another actor": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.ActorID = "other" }), at, time.Second)
		},
		"no user": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.UserID, b.ActorID = "", "" }), at, time.Second)
		},
		"an invalid command id": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.CommandID = "not-a-command" }), at, time.Second)
		},
		"an invalid tenant": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.TenantID = "" }), at, time.Second)
		},
		"an unlink with another operation": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.OperationID = "identity.account.link-start" }), at, time.Second)
		},
		"an unlink with another schema": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.SchemaID = "other" }), at, time.Second)
		},
		"an unlink with another schema version": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.SchemaVersion = 2 }), at, time.Second)
		},
		"an unlink with a link mode": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.LinkMode = 1 }), at, time.Second)
		},
		"an unlink without a record": func() error {
			return unlinkRead(context.Background(), repository, binding(func(b *identity.CommandBinding) { b.RecordID = "" }), at, time.Second)
		},
		"a link with the unlink operation": func() error { return linkRead(context.Background(), repository, unlink, at, time.Second) },
	}
	for name, refuse := range refusals {
		if err := refuse(); !errors.Is(err, risk.ErrInvalidCounterCommand) {
			t.Fatal("the original counter key read accepted", name, err)
		}
	}
}

// The counter charge read-back admits one to four strictly descending
// 32-bit key versions for this policy and preparation time, and refuses
// each invalid value alone.
func TestOriginalCounterKeyRowRefusesEachInvalidValue(t *testing.T) {
	at := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	largest := int64(^uint32(0))
	for name, tc := range map[string]struct {
		policy   string
		prepared time.Time
		count    int
		versions []int64
		want     []uint32
	}{
		"one version":            {"3", at, 1, []int64{7}, []uint32{7}},
		"four versions":          {"3", at, 4, []int64{9, 8, 7, 1}, []uint32{9, 8, 7, 1}},
		"the largest version":    {"3", at, 2, []int64{largest, 1}, []uint32{uint32(largest), 1}},
		"another policy":         {"4", at, 1, []int64{7}, nil},
		"another time":           {"3", at.Add(time.Microsecond), 1, []int64{7}, nil},
		"no versions":            {"3", at, 0, nil, nil},
		"five versions":          {"3", at, 5, []int64{9, 8, 7, 2, 1}, nil},
		"a count that differs":   {"3", at, 2, []int64{7}, nil},
		"version 0":              {"3", at, 1, []int64{0}, nil},
		"a version over 32 bits": {"3", at, 1, []int64{largest + 1}, nil},
		"ascending versions":     {"3", at, 2, []int64{7, 8}, nil},
		"a repeated version":     {"3", at, 2, []int64{7, 7}, nil},
	} {
		got, ok := originalCounterKeyRow(tc.policy, tc.prepared, tc.count, tc.versions, 3, at)
		if ok != (tc.want != nil) || !slices.Equal(got, tc.want) {
			t.Fatal("the counter charge read-back", name, got, ok)
		}
	}
}
